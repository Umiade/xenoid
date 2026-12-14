# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import hashlib
import json
import re
import secrets
import selectors
import shlex
import stat
import subprocess
from typing import Any, Mapping, Optional

from ..config import InstanceError
from ..daemon_client import (
    BOOTSTRAP_POLL_TIMEOUT_SECONDS,
    BOOTSTRAP_WORKER_TIMEOUT_MS,
    DaemonClient,
)

from ._constants import (
    _BOOTSTRAP_SEQUENCE_TIMEOUT_SECONDS,
    _DAEMON_TRANSPORT_TIMEOUT_SECONDS,
    _REGENERATION_RESTART_RECEIPT,
    _ROOTD_LEGACY_PATH,
    _ROOTD_PROCESS_RECORD,
    _ROOTD_PROCESS_SCHEMA,
    _ROOTD_PROVISION_TIMEOUT_SECONDS,
    _ROOTD_REMOTE_PATH,
    _ROOTD_RUN_DIRECTORY,
    _SOFT_REBOOT_TIMEOUT_SECONDS,
    _pkg,
)


class BootstrapMixin:
    def _rootd_output(
        self,
        args: list[str],
        *,
        timeout: float = 5,
        limit: int = 4096,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        if deadline is not None:
            remaining = deadline - _pkg().time.monotonic()
            if remaining <= 0:
                return None
            timeout = min(timeout, remaining)
        result = self.docker_exec(args, timeout=timeout)
        if result.get("ok") is not True:
            return None
        output = str(result.get("stdout", ""))
        if len(output.encode("utf-8", "replace")) > limit:
            return None
        return output.strip()

    def _rootd_stat(
        self,
        path: str,
        *,
        follow: bool = False,
        deadline: Optional[float] = None,
    ) -> Optional[tuple[int, int, int, int, int, int]]:
        args = ["stat"]
        if follow:
            args.append("-L")
        args.extend(["-c", "%d:%i:%u:%f:%h:%s", path])
        output = self._rootd_output(args, limit=256, deadline=deadline)
        if output is None:
            return None
        fields = output.split(":")
        if len(fields) != 6:
            return None
        try:
            return (
                int(fields[0]),
                int(fields[1]),
                int(fields[2]),
                int(fields[3], 16),
                int(fields[4]),
                int(fields[5]),
            )
        except ValueError:
            return None

    @staticmethod
    def _proc_start_time(value: str) -> Optional[int]:
        close = value.rfind(")")
        if close < 0:
            return None
        fields = value[close + 1:].strip().split()
        if len(fields) <= 19:
            return None
        try:
            start_time = int(fields[19])
        except ValueError:
            return None
        return start_time if start_time > 0 else None

    def _rootd_remote_digest(
        self,
        path: str,
        *,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        output = self._rootd_output(
            ["sha256sum", path],
            limit=256,
            deadline=deadline,
        )
        if output is None:
            return None
        digest = output.partition(" ")[0]
        return digest if re.fullmatch(r"[0-9a-f]{64}", digest) else None

    def _rootd_port_inodes(
        self,
        *,
        deadline: Optional[float] = None,
    ) -> tuple[set[str], bool]:
        expected_port = format(self.lease.rootd_port, "04X")
        loopback = {
            "0100007F",
            "00000000000000000000000001000000",
        }
        inodes: set[str] = set()
        conflict = False
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            output = self._rootd_output(
                ["cat", path],
                limit=64 * 1024,
                deadline=deadline,
            )
            if output is None:
                continue
            for line in output.splitlines()[1:]:
                fields = line.split()
                if len(fields) < 10 or fields[3] != "0A":
                    continue
                address, separator, port = fields[1].rpartition(":")
                if not separator or port.upper() != expected_port:
                    continue
                if address.upper() not in loopback:
                    conflict = True
                    continue
                inode = fields[9]
                if inode.isdigit():
                    inodes.add(inode)
        if len(inodes) > 1:
            conflict = True
        return inodes, conflict

    def _rootd_process_identity(
        self,
        pid: int,
        *,
        allowed_paths: frozenset[str],
        deadline: Optional[float] = None,
    ) -> Optional[dict[str, Any]]:
        if pid <= 1:
            return None
        process_stat = self._rootd_output(
            ["cat", f"/proc/{pid}/stat"],
            limit=4096,
            deadline=deadline,
        )
        status = self._rootd_output(
            ["cat", f"/proc/{pid}/status"],
            limit=64 * 1024,
            deadline=deadline,
        )
        executable = self._rootd_output(
            ["readlink", f"/proc/{pid}/exe"],
            limit=512,
            deadline=deadline,
        )
        if process_stat is None or status is None or executable not in allowed_paths:
            return None
        start_time = self._proc_start_time(process_stat)
        uid_line = next(
            (line for line in status.splitlines() if line.startswith("Uid:")),
            "",
        )
        uid_fields = uid_line.partition(":")[2].split()
        if start_time is None or len(uid_fields) != 4 or any(
            field != "0" for field in uid_fields
        ):
            return None
        executable_stat = self._rootd_stat(
            f"/proc/{pid}/exe",
            follow=True,
            deadline=deadline,
        )
        deployed_stat = self._rootd_stat(
            executable,
            follow=True,
            deadline=deadline,
        )
        if (
            executable_stat is None
            or deployed_stat is None
            or executable_stat[:2] != deployed_stat[:2]
            or executable_stat[2] != 0
            or not stat.S_ISREG(executable_stat[3])
            or stat.S_IMODE(executable_stat[3]) != 0o755
        ):
            return None
        digest = self._rootd_remote_digest(
            f"/proc/{pid}/exe",
            deadline=deadline,
        )
        deployed_digest = self._rootd_remote_digest(
            executable,
            deadline=deadline,
        )
        if digest is None or digest != deployed_digest:
            return None
        inodes, conflict = self._rootd_port_inodes(deadline=deadline)
        descriptors = self._rootd_output(
            ["ls", "-l", f"/proc/{pid}/fd"],
            limit=64 * 1024,
            deadline=deadline,
        )
        if conflict or len(inodes) != 1 or descriptors is None:
            return None
        inode = next(iter(inodes))
        if f"socket:[{inode}]" not in descriptors:
            return None
        return {
            "pid": pid,
            "startTime": start_time,
            "digest": digest,
            "executable": executable,
        }

    def _rootd_owned_process(
        self,
        *,
        deadline: Optional[float] = None,
    ) -> tuple[Optional[dict[str, Any]], str]:
        exists = self._rootd_output(
            ["test", "-e", _ROOTD_PROCESS_RECORD],
            deadline=deadline,
        )
        if exists is None:
            return None, "absent"
        directory = self._rootd_stat(
            _ROOTD_RUN_DIRECTORY,
            deadline=deadline,
        )
        record = self._rootd_stat(
            _ROOTD_PROCESS_RECORD,
            deadline=deadline,
        )
        if (
            directory is None
            or record is None
            or directory[2] != 0
            or not stat.S_ISDIR(directory[3])
            or stat.S_IMODE(directory[3]) != 0o700
            or record[2] != 0
            or not stat.S_ISREG(record[3])
            or stat.S_IMODE(record[3]) != 0o600
            or record[4] != 1
            or not 1 <= record[5] <= 256
        ):
            return None, "invalid"
        raw = self._rootd_output(
            ["cat", _ROOTD_PROCESS_RECORD],
            limit=256,
            deadline=deadline,
        )
        try:
            document = json.loads(raw) if raw is not None else None
        except json.JSONDecodeError:
            document = None
        if (
            not isinstance(document, dict)
            or set(document) != {"schema", "pid", "startTime"}
            or document.get("schema") != _ROOTD_PROCESS_SCHEMA
            or not isinstance(document.get("pid"), int)
            or isinstance(document.get("pid"), bool)
            or not isinstance(document.get("startTime"), int)
            or isinstance(document.get("startTime"), bool)
            or document["pid"] <= 1
            or document["startTime"] <= 0
        ):
            return None, "invalid"
        current_stat = self._rootd_output(
            ["cat", f"/proc/{document['pid']}/stat"],
            limit=4096,
            deadline=deadline,
        )
        if current_stat is None:
            return None, "stale"
        identity = self._rootd_process_identity(
            document["pid"],
            allowed_paths=frozenset({_ROOTD_REMOTE_PATH}),
            deadline=deadline,
        )
        # Container replacement can preserve process.json while reusing its
        # PID for another process. Remove only the stale record; the separate
        # port-inode check below still rejects any live listener.
        if (
            identity is None
            or identity["startTime"] != document["startTime"]
        ):
            return None, "stale"
        return identity, "valid"

    def _rootd_authentication(
        self,
        client: DaemonClient,
        *,
        deadline: Optional[float] = None,
    ) -> str:
        timeout = (
            None
            if deadline is None
            else max(0.0, min(5.0, deadline - _pkg().time.monotonic()))
        )
        if timeout == 0.0:
            return "rootd_unavailable"
        status = client.root_status(timeout=timeout)
        if (
            isinstance(status, dict)
            and status.get("ok") is True
            and (
                status.get("root") is True
                or status.get("uid") == 0
                or "uid=0" in str(status.get("stdout", ""))
            )
        ):
            return "ok"
        if isinstance(status, dict) and (
            status.get("httpStatus") == 401
            or status.get("error") in {"unauthorized", "rootd_unauthorized"}
            or status.get("errorCode") == "rootd_unauthorized"
        ):
            return "rootd_unauthorized"
        return "rootd_unavailable"

    def _terminate_rootd_process(
        self,
        identity: Mapping[str, Any],
        *,
        deadline: float,
    ) -> bool:
        pid = identity.get("pid")
        start_time = identity.get("startTime")
        if not isinstance(pid, int) or not isinstance(start_time, int):
            return False
        current = self._rootd_output(
            ["cat", f"/proc/{pid}/stat"],
            limit=4096,
            deadline=deadline,
        )
        if current is None or self._proc_start_time(current) != start_time:
            return False
        remaining = deadline - _pkg().time.monotonic()
        if remaining <= 0:
            return False
        self.docker_exec(["kill", "-TERM", str(pid)], timeout=remaining)
        term_deadline = min(deadline, _pkg().time.monotonic() + 2.0)
        while _pkg().time.monotonic() < term_deadline:
            current = self._rootd_output(
                ["cat", f"/proc/{pid}/stat"],
                limit=4096,
                deadline=term_deadline,
            )
            if current is None:
                return _pkg().time.monotonic() < term_deadline
            if self._proc_start_time(current) != start_time:
                return False
            _pkg().time.sleep(min(0.1, max(0.0, term_deadline - _pkg().time.monotonic())))
        remaining = deadline - _pkg().time.monotonic()
        if remaining <= 0:
            return False
        self.docker_exec(["kill", "-KILL", str(pid)], timeout=remaining)
        kill_deadline = min(deadline, _pkg().time.monotonic() + 2.0)
        while _pkg().time.monotonic() < kill_deadline:
            current = self._rootd_output(
                ["cat", f"/proc/{pid}/stat"],
                limit=4096,
                deadline=kill_deadline,
            )
            if current is None:
                return _pkg().time.monotonic() < kill_deadline
            if self._proc_start_time(current) != start_time:
                return False
            _pkg().time.sleep(min(0.1, max(0.0, kill_deadline - _pkg().time.monotonic())))
        return False

    def _rootd_engine_env(self) -> dict[str, str]:
        environment = self.docker_env()
        for name in tuple(environment):
            normalized = name.upper()
            if (
                "TOKEN" in normalized
                or "AUTHORIZATION" in normalized
                or "COOKIE" in normalized
            ):
                environment.pop(name, None)
        return environment

    def _legacy_rootd_probe(self, token: str, *, deadline: float) -> bool:
        remaining = deadline - _pkg().time.monotonic()
        container, _ = self._owned_container_record(
            timeout=max(0.0, remaining),
        )
        container_id = container.get("Id") if isinstance(container, dict) else None
        if (
            remaining <= 0
            or not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return False
        request = bytearray(
            (
                "GET /exec?cmd=id%20-u HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                f"X-Xenoid-Token: {token}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        )
        process: Optional[subprocess.Popen[bytes]] = None
        probe_timeout = min(5.0, max(0.0, deadline - _pkg().time.monotonic()))
        if probe_timeout <= 0:
            for index in range(len(request)):
                request[index] = 0
            return False
        try:
            process = _pkg().subprocess.Popen(
                [
                    *self.docker_base_cmd(),
                    "exec",
                    "-i",
                    container_id,
                    "/system/bin/toybox",
                    "nc",
                    "127.0.0.1",
                    str(self.lease.rootd_port),
                ],
                stdin=_pkg().subprocess.PIPE,
                stdout=_pkg().subprocess.PIPE,
                stderr=_pkg().subprocess.DEVNULL,
                env=self._rootd_engine_env(),
                close_fds=True,
            )
            response, _ = process.communicate(
                input=request,
                timeout=_pkg().bounded_timeout(probe_timeout),
            )
        except (OSError, subprocess.SubprocessError):
            if process is not None:
                try:
                    process.kill()
                    process.wait(timeout=1)
                except (OSError, subprocess.SubprocessError):
                    pass
            return False
        finally:
            for index in range(len(request)):
                request[index] = 0
        if process.returncode != 0 or len(response) > 64 * 1024:
            return False
        header, separator, body = response.partition(b"\r\n\r\n")
        if not separator or not header.startswith(b"HTTP/1.1 200 "):
            return False
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            return False
        stdout = parsed.get("stdout") if isinstance(parsed, dict) else None
        return (
            isinstance(parsed, dict)
            and parsed.get("ok") is True
            and isinstance(stdout, str)
            and stdout.strip() == "0"
        )

    def _adopt_legacy_rootd(
        self,
        token: str,
        *,
        deadline: float,
    ) -> tuple[bool, bool]:
        pids = self._rootd_output(
            ["pidof", ".netd-helper"],
            limit=256,
            deadline=deadline,
        )
        if pids is None:
            return False, False
        values = pids.split()
        if len(values) != 1 or not values[0].isdigit():
            return False, True
        identity = self._rootd_process_identity(
            int(values[0]),
            allowed_paths=frozenset({_ROOTD_REMOTE_PATH, _ROOTD_LEGACY_PATH}),
            deadline=deadline,
        )
        predeploy_digest = self._rootd_remote_digest(
            _ROOTD_REMOTE_PATH,
            deadline=deadline,
        )
        if (
            identity is None
            or predeploy_digest is None
            or identity["digest"] != predeploy_digest
            or not self._legacy_rootd_probe(token, deadline=deadline)
        ):
            return False, True
        return self._terminate_rootd_process(
            identity,
            deadline=deadline,
        ), True

    def _launch_rootd_with_token(
        self,
        container_id: str,
        token: str,
        timeout: float,
    ) -> bool:
        secret = bytearray(token.encode("ascii"))
        secret.append(0x0A)
        environment = self._rootd_engine_env()
        process: Optional[subprocess.Popen[bytes]] = None
        try:
            process = _pkg().subprocess.Popen(
                [
                    *self.docker_base_cmd(),
                    "exec",
                    "-i",
                    container_id,
                    _ROOTD_REMOTE_PATH,
                    str(self.lease.rootd_port),
                    _ROOTD_RUN_DIRECTORY,
                ],
                stdin=_pkg().subprocess.PIPE,
                stdout=_pkg().subprocess.DEVNULL,
                stderr=_pkg().subprocess.DEVNULL,
                env=environment,
                close_fds=True,
            )
            if process.stdin is None:
                return False
            process.stdin.write(secret)
            process.stdin.flush()
            process.stdin.close()
            return process.wait(timeout=_pkg().bounded_timeout(timeout)) == 0
        except (OSError, subprocess.SubprocessError):
            if process is not None:
                try:
                    process.kill()
                    process.wait(timeout=1)
                except (OSError, subprocess.SubprocessError):
                    pass
            return False
        finally:
            for index in range(len(secret)):
                secret[index] = 0

    def _remove_legacy_android_rootd_token(
        self,
        expected_container_id: str,
        *,
        deadline: float,
    ) -> bool:
        remaining = deadline - _pkg().time.monotonic()
        if remaining <= 0:
            return False
        parent = self.docker_exec(
            [
                "sh",
                "-c",
                "test -d /data/local/tmp && "
                "test ! -L /data/local/tmp && "
                "stat -c '%u:%g:%a' /data/local/tmp",
            ],
            timeout=min(5.0, remaining),
        )
        parent_identity = str(
            parent.get("stdout") or ""
        ).strip()
        if (
            parent.get("ok") is not True
            or parent_identity not in {"0:0:700", "2000:2000:771"}
        ):
            return False
        remaining = deadline - _pkg().time.monotonic()
        removed = self.docker_exec(
            ["rm", "-f", "--", "/data/local/tmp/.xenoid-rootd.token"],
            timeout=min(5.0, max(0.001, remaining)),
        )
        if removed.get("ok") is not True:
            return False
        remaining = deadline - _pkg().time.monotonic()
        synced = self.docker_exec(
            ["sync"],
            timeout=min(5.0, max(0.001, remaining)),
        )
        if synced.get("ok") is not True:
            return False
        remaining = deadline - _pkg().time.monotonic()
        container, _ = self._owned_container_record(
            timeout=max(0.001, min(5.0, remaining)),
        )
        return (
            isinstance(container, Mapping)
            and container.get("Id") == expected_container_id
        )

    def ensure_rootd_root(
        self,
        timeout: float = _ROOTD_PROVISION_TIMEOUT_SECONDS,
        client: Optional[DaemonClient] = None,
    ) -> dict[str, Any]:
        """Provision only an owned native rootd using the daemon's private token."""
        if _pkg().which("docker") is None:
            return {"ok": False, "code": "rootd_unavailable", "error": "rootd_unavailable"}
        deadline = _pkg().time.monotonic() + max(
            0.0,
            min(timeout, _ROOTD_PROVISION_TIMEOUT_SECONDS),
        )
        daemon_client = client or self.daemon_client(timeout=2.0)

        def remaining(cap: float = _ROOTD_PROVISION_TIMEOUT_SECONDS) -> float:
            return min(cap, max(0.0, deadline - _pkg().time.monotonic()))

        def failure(code: str) -> dict[str, Any]:
            return {"ok": False, "code": code, "error": code}

        try:
            self.migrate_legacy_token_state()
        except InstanceError:
            return failure("legacy_token_state_invalid")
        container, _ = self._owned_container_record(timeout=remaining(5.0))
        container_id = (
            container.get("Id") if isinstance(container, Mapping) else None
        )
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return failure("rootd_resource_conflict")
        if not self._remove_legacy_android_rootd_token(
            container_id,
            deadline=deadline,
        ):
            return failure(
                "rootd_unavailable"
                if remaining() <= 0
                else "legacy_token_state_invalid"
            )

        token: Optional[str] = None
        while remaining() > 0:
            token = daemon_client.read_private_token(
                force=True,
                timeout=remaining(5.0),
            )
            if token is not None:
                break
            sleep_for = remaining(0.2)
            if sleep_for > 0:
                _pkg().time.sleep(sleep_for)
        if token is None:
            return failure(
                "rootd_unavailable"
                if remaining() <= 0
                else "daemon_token_unavailable"
            )

        abi = self._rootd_output(
            ["getprop", "ro.product.cpu.abi"],
            limit=128,
            deadline=deadline,
        )
        if remaining() <= 0:
            return failure("rootd_unavailable")
        arch = "arm64" if abi and ("arm64" in abi or "aarch64" in abi) else "x86_64"
        try:
            candidate = self._artifact_output(
                "liveDeploy",
                f"native/xenoid-rootd/xenoid-rootd-{arch}",
            )
            candidate_state = candidate.stat()
            if not stat.S_ISREG(candidate_state.st_mode):
                raise OSError
            candidate_digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except (InstanceError, OSError):
            return failure("rootd_deploy_failed")

        owned, record_state = self._rootd_owned_process(deadline=deadline)
        if remaining() <= 0:
            return failure("rootd_unavailable")
        legacy_adopted = False
        if owned is not None:
            authentication = self._rootd_authentication(
                daemon_client,
                deadline=deadline,
            )
            if authentication == "ok" and owned["digest"] == candidate_digest:
                return {
                    "ok": True,
                    "runsAsRoot": True,
                    "authenticated": True,
                    "reused": True,
                    "port": self.lease.rootd_port,
                }
            if authentication == "rootd_unauthorized":
                return failure("rootd_unauthorized")
            if not self._terminate_rootd_process(owned, deadline=deadline):
                return failure(
                    "rootd_unavailable"
                    if remaining() <= 0
                    else "rootd_resource_conflict"
                )
        elif record_state == "invalid":
            return failure("rootd_resource_conflict")
        elif record_state == "stale":
            remove_timeout = remaining()
            if remove_timeout <= 0:
                return failure("rootd_unavailable")
            removed = self.docker_exec(
                ["rm", "-f", _ROOTD_PROCESS_RECORD],
                timeout=remove_timeout,
            )
            if removed.get("ok") is not True:
                return failure(
                    "rootd_unavailable"
                    if remaining() <= 0
                    else "rootd_resource_conflict"
                )

        inodes, listener_conflict = self._rootd_port_inodes(deadline=deadline)
        if remaining() <= 0:
            return failure("rootd_unavailable")
        if inodes or listener_conflict:
            if record_state != "absent" or listener_conflict:
                return failure("rootd_resource_conflict")
            adopted, legacy_seen = self._adopt_legacy_rootd(
                token,
                deadline=deadline,
            )
            if not adopted:
                return failure(
                    "rootd_unavailable"
                    if remaining() <= 0
                    else "rootd_resource_conflict"
                )
            legacy_adopted = legacy_seen

        push_timeout = remaining(15.0)
        if push_timeout <= 0:
            return failure("rootd_unavailable")
        push = self.adb(
            ["push", str(candidate), _ROOTD_REMOTE_PATH],
            timeout=push_timeout,
        )
        if push.get("ok") is not True:
            return failure(
                "rootd_unavailable"
                if remaining() <= 0
                else "rootd_deploy_failed"
            )
        for command in (
            ["chown", "0:0", _ROOTD_REMOTE_PATH],
            ["chmod", "0755", _ROOTD_REMOTE_PATH],
        ):
            command_timeout = remaining()
            if command_timeout <= 0:
                return failure("rootd_unavailable")
            prepared = self.docker_exec(command, timeout=command_timeout)
            if prepared.get("ok") is not True:
                return failure(
                    "rootd_unavailable"
                    if remaining() <= 0
                    else "rootd_deploy_failed"
                )
        if self._rootd_remote_digest(
            _ROOTD_REMOTE_PATH,
            deadline=deadline,
        ) != candidate_digest:
            return failure(
                "rootd_unavailable"
                if remaining() <= 0
                else "rootd_deploy_failed"
            )
        cleanup_timeout = remaining()
        if cleanup_timeout <= 0:
            return failure("rootd_unavailable")
        self.docker_exec(
            ["rm", "-f", _ROOTD_LEGACY_PATH],
            timeout=cleanup_timeout,
        )

        ownership_timeout = remaining()
        if ownership_timeout <= 0:
            return failure("rootd_unavailable")
        container, _ = self._owned_container_record(timeout=ownership_timeout)
        container_id = container.get("Id") if isinstance(container, dict) else None
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return failure("rootd_resource_conflict")
        launch_timeout = remaining(10.0)
        if launch_timeout <= 0 or not self._launch_rootd_with_token(
            container_id,
            token,
            launch_timeout,
        ):
            return failure("rootd_unavailable")

        last_authentication = "rootd_unavailable"
        while remaining() > 0:
            process, state = self._rootd_owned_process(deadline=deadline)
            if (
                process is not None
                and state == "valid"
                and process["digest"] == candidate_digest
            ):
                last_authentication = self._rootd_authentication(
                    daemon_client,
                    deadline=deadline,
                )
                if last_authentication == "ok":
                    return {
                        "ok": True,
                        "runsAsRoot": True,
                        "authenticated": True,
                        "reused": False,
                        "legacyAdopted": legacy_adopted,
                        "port": self.lease.rootd_port,
                    }
                if last_authentication == "rootd_unauthorized":
                    break
            sleep_for = remaining(0.2)
            if sleep_for > 0:
                _pkg().time.sleep(sleep_for)
        return failure(last_authentication)

    def daemon_client(self, timeout: float = 10.0) -> DaemonClient:
        docker_argv = tuple(self.docker_base_cmd())
        cached = getattr(self, "_cached_daemon_client", None)
        if (
            cached is not None
            and cached._docker_argv == docker_argv
            and cached.timeout == timeout
        ):
            return cached
        client = _pkg().DaemonClient(
            context=self.context,
            lease=self.lease,
            docker_argv=docker_argv,
            timeout=timeout,
        )
        if cached is not None and cached._docker_argv == docker_argv:
            with cached._token_lock:
                if cached._token is not None and cached._token_container_id is not None:
                    client._token = bytearray(cached._token)
                    client._token_container_id = cached._token_container_id
                    client._token_verified_monotonic = cached._token_verified_monotonic
        if timeout == 10.0 or cached is None:
            self._cached_daemon_client = client
        return client

    def wait_daemon_transport(
        self,
        timeout: float = _DAEMON_TRANSPORT_TIMEOUT_SECONDS,
        *,
        allow_activity_launch: bool = True,
    ) -> dict[str, Any]:
        """Bind and prove the listener without consulting aggregate health."""
        started = _pkg().time.monotonic()
        deadline = started + max(0.0, min(timeout, _DAEMON_TRANSPORT_TIMEOUT_SECONDS))
        midpoint = started + (deadline - started) / 2.0
        client = self.daemon_client(timeout=2.0)
        attempts = 0
        launches = 0
        recovered = False

        def remaining(cap: float) -> float:
            return min(cap, max(0.0, deadline - _pkg().time.monotonic()))

        initial_remaining = remaining(_DAEMON_TRANSPORT_TIMEOUT_SECONDS)
        if initial_remaining <= 0:
            return {
                "ok": False,
                "code": "daemon_transport_timeout",
                "error": "daemon_transport_timeout",
                "transportReady": False,
            }
        self.forward_daemon_port(timeout=initial_remaining)
        while True:
            transport_remaining = remaining(2.0)
            if transport_remaining <= 0:
                return {
                    "ok": False,
                    "code": "daemon_transport_timeout",
                    "error": "daemon_transport_timeout",
                    "transportReady": False,
                    "attempts": attempts,
                    "activityLaunches": launches,
                }
            attempts += 1
            transport = client.transport(timeout=transport_remaining)
            if transport.get("ok") is True:
                return {
                    "ok": True,
                    "transportReady": True,
                    "attempts": attempts,
                    "activityLaunches": launches,
                    "midpointRecovery": recovered,
                }
            now = _pkg().time.monotonic()
            if launches == 0 and allow_activity_launch:
                launch_remaining = remaining(_DAEMON_TRANSPORT_TIMEOUT_SECONDS)
                if launch_remaining <= 0:
                    continue
                launch = self.launch_daemon_activity_once(timeout=launch_remaining)
                launches = 1
                if launch.get("ok") is not True:
                    return {
                        "ok": False,
                        "code": "daemon_activity_launch_failed",
                        "error": "daemon_activity_launch_failed",
                        "transportReady": False,
                    }
                forward_remaining = remaining(_DAEMON_TRANSPORT_TIMEOUT_SECONDS)
                if forward_remaining > 0:
                    self.forward_daemon_port(timeout=forward_remaining)
            elif not recovered and allow_activity_launch and now >= midpoint:
                force_stop_remaining = remaining(10.0)
                if force_stop_remaining <= 0:
                    continue
                self.adb(
                    ["shell", "am", "force-stop", "dev.xenoid.daemon"],
                    timeout=force_stop_remaining,
                )
                launch_remaining = remaining(_DAEMON_TRANSPORT_TIMEOUT_SECONDS)
                if launch_remaining <= 0:
                    continue
                launch = self.launch_daemon_activity_once(timeout=launch_remaining)
                launches += 1
                recovered = True
                if launch.get("ok") is not True:
                    return {
                        "ok": False,
                        "code": "daemon_activity_launch_failed",
                        "error": "daemon_activity_launch_failed",
                        "transportReady": False,
                    }
                forward_remaining = remaining(_DAEMON_TRANSPORT_TIMEOUT_SECONDS)
                if forward_remaining > 0:
                    self.forward_daemon_port(timeout=forward_remaining)
            sleep_remaining = remaining(0.25)
            if sleep_remaining > 0:
                _pkg().time.sleep(sleep_remaining)

    def _daemon_runtime_epoch(
        self,
        *,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        def remaining(cap: float = 5.0) -> float:
            if deadline is None:
                return cap
            return min(cap, max(0.0, deadline - _pkg().time.monotonic()))

        ownership_timeout = remaining()
        if ownership_timeout <= 0:
            return None
        container, _ = self._owned_container_record(timeout=ownership_timeout)
        container_id = container.get("Id") if isinstance(container, dict) else None
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return None

        def output(args: list[str], limit: int) -> Optional[str]:
            if remaining() <= 0:
                return None
            return self._rootd_output(args, limit=limit, deadline=deadline)

        if (
            type(self)._rootd_output is _pkg().RuntimeManager._rootd_output
            and "_rootd_output" not in self.__dict__
        ):
            batch_script = (
                "set -e; "
                "pids=$(pidof dev.xenoid.daemon); "
                "set -- $pids; [ \"$#\" -eq 1 ]; pid=$1; "
                "case \"$pid\" in ''|*[!0-9]*) exit 1;; esac; "
                "b=$(cat \"/proc/$pid/stat\"); "
                "u=$(awk '/^Uid:/ {print $2,$3,$4,$5; exit}' \"/proc/$pid/status\"); "
                "au=$(stat -c '%u' /data/data/dev.xenoid.daemon); "
                "bid=$(cat /proc/sys/kernel/random/boot_id); "
                "a=$(cat \"/proc/$pid/stat\"); "
                "printf 'PID=%s\\nAU=%s\\nBID=%s\\nUID=%s\\nBEFORE=%s\\nAFTER=%s\\n' "
                "\"$pid\" \"$au\" \"$bid\" \"$u\" \"$b\" \"$a\""
            )
            raw = output(["sh", "-c", batch_script], 16384)
            if raw is None:
                return None
            parsed: dict[str, str] = {}
            for line in raw.splitlines():
                k, sep, v = line.partition("=")
                if sep and k in {"PID", "AU", "BID", "UID", "BEFORE", "AFTER"}:
                    parsed[k] = v
            if (
                len(parsed) != 6
                or not parsed["PID"].isdigit()
            ):
                return None
            pid = int(parsed["PID"])
            before = parsed["BEFORE"]
            status = f"Uid:\t{parsed['UID']}"
            app_uid = parsed["AU"].strip()
            boot_id = parsed["BID"].strip()
            after = parsed["AFTER"]
        else:
            pids = output(["pidof", "dev.xenoid.daemon"], 256)
            if pids is None:
                return None
            values = pids.split()
            if len(values) != 1 or not values[0].isdigit():
                return None
            pid = int(values[0])
            before = output(["cat", f"/proc/{pid}/stat"], 4096)
            status = output(["cat", f"/proc/{pid}/status"], 64 * 1024)
            app_uid = output(
                ["stat", "-c", "%u", "/data/data/dev.xenoid.daemon"],
                64,
            )
            boot_id = output(["cat", "/proc/sys/kernel/random/boot_id"], 128)
            after = output(["cat", f"/proc/{pid}/stat"], 4096)
        start_time = self._proc_start_time(before or "")
        uid_line = next(
            (line for line in (status or "").splitlines() if line.startswith("Uid:")),
            "",
        )
        uid_fields = uid_line.partition(":")[2].split()
        if (
            before is None
            or self._proc_start_time(after or "") != start_time
            or start_time is None
            or app_uid is None
            or len(uid_fields) != 4
            or any(field != app_uid for field in uid_fields)
            or boot_id is None
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                boot_id,
            ) is None
        ):
            return None
        material = (
            "dev.xenoid.daemon-runtime/v1\n"
            f"{container_id}\n{pid}\n{start_time}\n{boot_id}\n"
        ).encode("ascii")
        return hashlib.sha256(material).hexdigest()

    def _userspace_runtime_epoch(
        self,
        *,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        """Epoch of the Android userspace (system_server PID + start time).

        Unlike the daemon epoch this changes only when zygote/system_server
        restarts, so it is the regeneration soft-reboot proof: a START_STICKY
        daemon-only restart must not count as an observed userspace restart.
        """

        def remaining(cap: float = 5.0) -> float:
            if deadline is None:
                return cap
            return min(cap, max(0.0, deadline - _pkg().time.monotonic()))

        ownership_timeout = remaining()
        if ownership_timeout <= 0:
            return None
        container, _ = self._owned_container_record(timeout=ownership_timeout)
        container_id = container.get("Id") if isinstance(container, dict) else None
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return None

        def output(args: list[str], limit: int) -> Optional[str]:
            if remaining() <= 0:
                return None
            return self._rootd_output(args, limit=limit, deadline=deadline)

        if (
            type(self)._rootd_output is _pkg().RuntimeManager._rootd_output
            and "_rootd_output" not in self.__dict__
        ):
            batch_script = (
                "set -e; "
                "pids=$(pidof system_server); "
                "set -- $pids; [ \"$#\" -eq 1 ]; pid=$1; "
                "case \"$pid\" in ''|*[!0-9]*) exit 1;; esac; "
                "b=$(cat \"/proc/$pid/stat\"); "
                "bid=$(cat /proc/sys/kernel/random/boot_id); "
                "a=$(cat \"/proc/$pid/stat\"); "
                "printf 'PID=%s\\nBID=%s\\nBEFORE=%s\\nAFTER=%s\\n' \"$pid\" \"$bid\" \"$b\" \"$a\""
            )
            raw = output(["sh", "-c", batch_script], 16384)
            if raw is None:
                return None
            parsed_u: dict[str, str] = {}
            for line in raw.splitlines():
                k, sep, v = line.partition("=")
                if sep and k in {"PID", "BID", "BEFORE", "AFTER"}:
                    parsed_u[k] = v
            if len(parsed_u) != 4 or not parsed_u["PID"].isdigit():
                return None
            pid = int(parsed_u["PID"])
            before = parsed_u["BEFORE"]
            boot_id = parsed_u["BID"].strip()
            after = parsed_u["AFTER"]
        else:
            pids = output(["pidof", "system_server"], 256)
            if pids is None:
                return None
            values = pids.split()
            if len(values) != 1 or not values[0].isdigit():
                return None
            pid = int(values[0])
            before = output(["cat", f"/proc/{pid}/stat"], 4096)
            boot_id = output(["cat", "/proc/sys/kernel/random/boot_id"], 128)
            after = output(["cat", f"/proc/{pid}/stat"], 4096)
        start_time = self._proc_start_time(before or "")
        if (
            before is None
            or self._proc_start_time(after or "") != start_time
            or start_time is None
            or boot_id is None
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                boot_id,
            ) is None
        ):
            return None
        material = (
            "dev.xenoid.userspace-runtime/v1\n"
            f"{container_id}\n{pid}\n{start_time}\n{boot_id}\n"
        ).encode("ascii")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _bootstrap_terminal_result(status: Mapping[str, Any]) -> dict[str, Any]:
        components = status.get("components")
        root = components.get("root") if isinstance(components, dict) else None
        control_ready = isinstance(root, dict) and root.get("ok") is True
        result: dict[str, Any] = {
            "ok": control_ready,
            "transportReady": True,
            "controlReady": control_ready,
            "ready": status.get("state") == "ready",
            "state": status.get("state"),
            "generation": status.get("generation"),
            "instanceId": status.get("instanceId"),
            "runtimeEpoch": status.get("runtimeEpoch"),
            "components": components if isinstance(components, dict) else {},
        }
        error_code = status.get("errorCode")
        if isinstance(error_code, str):
            result["errorCode"] = error_code
        if not control_ready:
            root_error = root.get("errorCode") if isinstance(root, dict) else None
            code = (
                error_code if isinstance(error_code, str)
                else root_error if isinstance(root_error, str)
                else "rootd_unavailable"
            )
            result["code"] = code
            result["error"] = code
        return result

    def reconcile_bootstrap(
        self,
        timeout: float = _BOOTSTRAP_SEQUENCE_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Run the sole listener -> rootd -> component-bootstrap sequence."""
        requested_timeout = max(0.0, min(timeout, _BOOTSTRAP_SEQUENCE_TIMEOUT_SECONDS))
        parent_timeout = _pkg().bounded_timeout(requested_timeout)
        effective_timeout = requested_timeout if parent_timeout is None else parent_timeout
        if effective_timeout <= 0:
            return {
                "ok": False,
                "transportReady": False,
                "controlReady": False,
                "code": "bootstrap_timeout",
                "error": "bootstrap_timeout",
            }
        outer_deadline = _pkg().time.monotonic() + effective_timeout
        transport = self.wait_daemon_transport(
            min(_DAEMON_TRANSPORT_TIMEOUT_SECONDS, outer_deadline - _pkg().time.monotonic())
        )
        if transport.get("ok") is not True:
            return transport
        permissions = self.ensure_daemon_runtime_permissions()
        if permissions.get("ok") is not True:
            return {
                "ok": False,
                "transportReady": True,
                "controlReady": False,
                "code": "daemon_permission_grant_failed",
                "error": "daemon_permission_grant_failed",
            }
        client = self.daemon_client(timeout=5.0)
        root_deadline = min(
            outer_deadline,
            _pkg().time.monotonic() + _ROOTD_PROVISION_TIMEOUT_SECONDS,
        )
        rootd = self.ensure_rootd_root(
            max(0.0, root_deadline - _pkg().time.monotonic()),
            client,
        )
        reprovisioned = False
        root_remaining = root_deadline - _pkg().time.monotonic()
        if (
            rootd.get("ok") is not True
            and rootd.get("code") == "rootd_unavailable"
            and root_remaining > 0.0
        ):
            reprovisioned = True
            rootd = self.ensure_rootd_root(root_remaining, client)
        if rootd.get("ok") is not True:
            return {
                "ok": False,
                "transportReady": True,
                "controlReady": False,
                "code": rootd.get("code", "rootd_unavailable"),
                "error": rootd.get("code", "rootd_unavailable"),
                "rootdReprovisioned": reprovisioned,
            }
        runtime_epoch = self._daemon_runtime_epoch(deadline=outer_deadline)
        remaining = outer_deadline - _pkg().time.monotonic()
        if runtime_epoch is None or remaining < 1.0:
            return {
                "ok": False,
                "transportReady": True,
                "controlReady": True,
                "code": "daemon_runtime_identity_unavailable",
                "error": "daemon_runtime_identity_unavailable",
            }
        timeout_ms = min(
            BOOTSTRAP_WORKER_TIMEOUT_MS,
            max(1000, int(remaining * 1000)),
        )
        accepted = client.bootstrap_reconcile(
            self.context.instance_id,
            runtime_epoch,
            timeout_ms,
        )
        generation = accepted.get("generation")
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation <= 0
            or accepted.get("runtimeEpoch") != runtime_epoch
        ):
            code = accepted.get("code")
            safe_code = code if isinstance(code, str) else "bootstrap_reconcile_failed"
            return {
                "ok": False,
                "transportReady": True,
                "controlReady": True,
                "code": safe_code,
                "error": safe_code,
            }
        if accepted.get("state") in {"ready", "degraded", "failed"}:
            result = self._bootstrap_terminal_result(accepted)
            result["rootdReprovisioned"] = reprovisioned
            return result

        poll_deadline = min(
            outer_deadline,
            _pkg().time.monotonic() + BOOTSTRAP_POLL_TIMEOUT_SECONDS,
        )
        try:
            while _pkg().time.monotonic() < poll_deadline:
                remaining = poll_deadline - _pkg().time.monotonic()
                status = client.bootstrap_status(timeout=min(5.0, remaining))
                if (
                    status.get("generation") == generation
                    and status.get("runtimeEpoch") == runtime_epoch
                    and status.get("state") in {"ready", "degraded", "failed"}
                ):
                    result = self._bootstrap_terminal_result(status)
                    result["rootdReprovisioned"] = reprovisioned
                    return result
                if status.get("generation") not in (None, generation):
                    return {
                        "ok": False,
                        "transportReady": True,
                        "controlReady": True,
                        "code": "bootstrap_generation_conflict",
                        "error": "bootstrap_generation_conflict",
                    }
                _pkg().time.sleep(min(0.25, max(0.0, remaining)))
        except (KeyboardInterrupt, SystemExit):
            client.bootstrap_cancel(generation, timeout=2.0)
            raise
        client.bootstrap_cancel(generation, timeout=2.0)
        return {
            "ok": False,
            "transportReady": True,
            "controlReady": True,
            "code": "bootstrap_timeout",
            "error": "bootstrap_timeout",
            "generation": generation,
        }

    def _rootd_exec(
        self,
        command: str,
        token: str,
        *,
        deadline: Optional[float] = None,
        timeout_ms: int = 30000,
    ) -> Optional[dict[str, Any]]:
        """Run one command through the token-gated rootd /exec endpoint.

        Host-side transport is ``docker exec toybox nc`` so this never depends
        on the daemon HTTP API, which is unreachable mid soft-reboot.
        """
        body = command.encode("utf-8")
        if (
            not body
            or len(body) > 4096
            or re.fullmatch(r"[0-9a-f]{32}", token) is None
        ):
            return None
        if deadline is not None and deadline - _pkg().time.monotonic() <= 0:
            return None
        container, _ = self._owned_container_record(
            timeout=5.0 if deadline is None else max(0.0, deadline - _pkg().time.monotonic())
        )
        container_id = container.get("Id") if isinstance(container, dict) else None
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        ):
            return None
        timeout_ms = max(100, min(timeout_ms, 230000))
        request_id = secrets.token_hex(16)
        request = bytearray(
            (
                "POST /exec HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                f"X-Xenoid-Token: {token}\r\n"
                f"X-Xenoid-Request-Id: {request_id}\r\n"
                f"X-Xenoid-Timeout-Ms: {timeout_ms}\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            + body
        )
        probe_timeout = 5.0 + timeout_ms / 1000.0
        if deadline is not None:
            probe_timeout = min(probe_timeout, max(0.0, deadline - _pkg().time.monotonic()))
        if probe_timeout <= 0:
            for index in range(len(request)):
                request[index] = 0
            return None
        process: Optional[subprocess.Popen[bytes]] = None
        try:
            process = _pkg().subprocess.Popen(
                [
                    *self.docker_base_cmd(),
                    "exec",
                    "-i",
                    container_id,
                    "/system/bin/toybox",
                    "nc",
                    "127.0.0.1",
                    str(self.lease.rootd_port),
                ],
                stdin=_pkg().subprocess.PIPE,
                stdout=_pkg().subprocess.PIPE,
                stderr=_pkg().subprocess.DEVNULL,
                env=self._rootd_engine_env(),
                close_fds=True,
            )
            # toybox nc exits on stdin EOF without waiting for the peer, so
            # hold stdin open and read until rootd closes (Connection: close).
            assert process.stdin is not None and process.stdout is not None
            process.stdin.write(request)
            process.stdin.flush()
            selector = selectors.DefaultSelector()
            chunks: list[bytes] = []
            received = 0
            read_deadline = _pkg().time.monotonic() + probe_timeout
            try:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = read_deadline - _pkg().time.monotonic()
                    if remaining <= 0 or received > 128 * 1024:
                        break
                    events = selector.select(min(1.0, remaining))
                    if not events:
                        if process.poll() is not None:
                            break
                        continue
                    chunk = process.stdout.read1(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    received += len(chunk)
            finally:
                selector.close()
            response = b"".join(chunks)
        except (OSError, subprocess.SubprocessError):
            if process is not None:
                try:
                    process.kill()
                    process.wait(timeout=1)
                except (OSError, subprocess.SubprocessError):
                    pass
            return None
        finally:
            for index in range(len(request)):
                request[index] = 0
            if process is not None:
                try:
                    if process.stdin is not None:
                        process.stdin.close()
                    process.wait(timeout=2)
                except (OSError, subprocess.SubprocessError):
                    try:
                        process.kill()
                        process.wait(timeout=1)
                    except (OSError, subprocess.SubprocessError):
                        pass
        if process.returncode not in (0, None) or not response or len(response) > 128 * 1024:
            return None
        header, separator, response_body = response.partition(b"\r\n\r\n")
        if not separator or not header.startswith(b"HTTP/1.1 200 "):
            return None
        try:
            parsed = json.loads(response_body.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            return None
        if (
            not isinstance(parsed, dict)
            or parsed.get("requestId") != request_id
            or not isinstance(parsed.get("ok"), bool)
        ):
            return None
        return parsed

    def regeneration_restart_receipt(self, transaction_id: str) -> dict[str, Any]:
        if re.fullmatch(r"[0-9a-f]{32}", transaction_id) is None:
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        result = self.docker_exec(
            ["cat", _REGENERATION_RESTART_RECEIPT],
            timeout=10,
        )
        value = str(result.get("stdout") or "").strip()
        return {
            "ok": result.get("ok") is True and value == transaction_id,
            "transactionId": value if re.fullmatch(r"[0-9a-f]{32}", value) else None,
        }

    def clear_regeneration_restart_receipt(self, transaction_id: str) -> dict[str, Any]:
        observed = self.regeneration_restart_receipt(transaction_id)
        if observed.get("ok") is not True:
            return {"ok": True, "removed": False}
        removed = self.docker_exec(
            ["rm", "-f", _REGENERATION_RESTART_RECEIPT],
            timeout=10,
        )
        return {
            "ok": removed.get("ok") is True,
            "removed": removed.get("ok") is True,
        }

    def soft_reboot(
        self,
        timeout: float = _SOFT_REBOOT_TIMEOUT_SECONDS,
        *,
        require_health: bool = True,
        reset_ssaid: bool = False,
        userspace_restart_observed: bool = False,
        restart_receipt: Optional[str] = None,
    ) -> dict[str, Any]:
        """Restart Android userspace (rild, zygote, then keystore2) in place.
        Host-driven through rootd because the zygote restart kills the daemon
        itself. Readiness is observed as a genuine ``sys.boot_completed``
        clear -> set transition. For identity regeneration, the SSAID store is
        deleted in the same rootd request immediately before the zygote
        restart. A resumed caller that already observed a new userspace epoch
        can skip that restart while still completing the delayed keystore2 and
        control-plane reconciliation. Only after the replacement
        system_server is ready do we restart keystore2, so it binds the new
        PackageManager instead of retaining a dead handle to the old one.
        """
        requested_timeout = max(0.0, min(timeout, _SOFT_REBOOT_TIMEOUT_SECONDS))
        parent_timeout = _pkg().bounded_timeout(requested_timeout)
        effective_timeout = requested_timeout if parent_timeout is None else parent_timeout
        deadline = _pkg().time.monotonic() + effective_timeout

        def remaining(cap: float = 5.0) -> float:
            return min(cap, max(0.0, deadline - _pkg().time.monotonic()))

        def failure(code: str, **extra: Any) -> dict[str, Any]:
            return {"ok": False, "code": code, "error": code, **extra}
        if restart_receipt is not None and re.fullmatch(
            r"[0-9a-f]{32}", restart_receipt
        ) is None:
            return failure("device_regeneration_state_invalid")

        client = self.daemon_client(timeout=remaining(10.0))
        rootd = self.ensure_rootd_root(remaining(60.0), client)
        if rootd.get("ok") is not True:
            code = rootd.get("code", "rootd_unavailable")
            return failure(code if isinstance(code, str) else "rootd_unavailable")
        token = client.read_private_token(force=True, timeout=remaining(5.0))
        if token is None:
            return failure("daemon_token_unavailable")

        def exec_checked(command: str) -> Optional[dict[str, Any]]:
            result = self._rootd_exec(command, token, deadline=deadline)
            if (
                result is None
                or result.get("ok") is not True
                or result.get("exitCode") != 0
            ):
                return None
            return result


        if userspace_restart_observed:
            if restart_receipt is not None and self.regeneration_restart_receipt(
                restart_receipt
            ).get("ok") is not True:
                return failure("soft_reboot_receipt_missing")
            booted = self._rootd_output(
                ["getprop", "sys.boot_completed"],
                limit=32,
                deadline=deadline,
            ) == "1"
            if not booted:
                return failure("soft_reboot_transition_missing")
        else:
            if remaining() <= 0:
                return failure("soft_reboot_timeout")
            restart_commands = ["set -e", 'setprop sys.boot_completed ""']
            if restart_receipt is not None:
                restart_commands.extend(
                    (
                        "umask 077",
                        "rm -f -- " + _REGENERATION_RESTART_RECEIPT,
                        "rm -f -- " + _REGENERATION_RESTART_RECEIPT + ".new",
                    )
                )
            if reset_ssaid:
                restart_commands.append(
                    "for d in /data/system/users/*; do "
                    "[ -d \"$d\" ] || continue; u=${d##*/}; "
                    "case \"$u\" in ''|*[!0-9]*) continue;; esac; "
                    "[ \"$u\" = 0 ] || exit 73; done; "
                    "rm -f -- /data/system/users/0/settings_ssaid.xml"
                )
            if restart_receipt is not None:
                restart_commands.extend(
                    (
                        "printf '%s\\n' "
                        + shlex.quote(restart_receipt)
                        + " > "
                        + _REGENERATION_RESTART_RECEIPT
                        + ".new",
                        "chmod 600 " + _REGENERATION_RESTART_RECEIPT + ".new",
                        "mv -f "
                        + _REGENERATION_RESTART_RECEIPT
                        + ".new "
                        + _REGENERATION_RESTART_RECEIPT,
                        "sync",
                    )
                )
            restart_commands.extend(
                (
                    "setprop ctl.restart vendor.ril-daemon",
                    "setprop ctl.restart vendor.radio-config-aidl",
                    "setprop ctl.restart zygote",
                )
            )
            if exec_checked(";".join(restart_commands)) is None:
                return failure("soft_reboot_exec_failed", service="zygote")

            booted = False
            while _pkg().time.monotonic() < deadline:
                value = self._rootd_output(
                    ["getprop", "sys.boot_completed"],
                    limit=32,
                    deadline=deadline,
                )
                if value == "1":
                    booted = True
                    break
                _pkg().time.sleep(min(1.0, remaining()))
            if not booted:
                return failure("soft_reboot_timeout")
        if exec_checked("setprop ctl.restart keystore2") is None:
            return failure("soft_reboot_exec_failed", service="keystore2")
        keystore_ready = False
        while _pkg().time.monotonic() < deadline:
            service_state = self._rootd_output(
                ["getprop", "init.svc.keystore2"],
                limit=32,
                deadline=deadline,
            )
            if service_state == "running":
                checked = self._rootd_exec(
                    "service check android.system.keystore2.IKeystoreService/default >/dev/null",
                    token,
                    deadline=deadline,
                )
                if (
                    checked is not None
                    and checked.get("ok") is True
                    and checked.get("exitCode") == 0
                ):
                    keystore_ready = True
                    break
            _pkg().time.sleep(min(0.25, remaining()))
        if not keystore_ready:
            return failure("soft_reboot_keystore_timeout")

        # The daemon returns via its BOOT_COMPLETED receiver but stays at
        # transport_ready until the host re-runs the bootstrap sequence; that
        # sequence is the existing readiness probe for the control plane.
        reinstated = False
        attempts = 0
        while _pkg().time.monotonic() < deadline and attempts < 2:
            attempts += 1
            bootstrap = self.reconcile_bootstrap(remaining(120.0))
            if bootstrap.get("controlReady") is True:
                proxy = self.reconcile_proxy_desired()
                if proxy.get("ok") is not True:
                    code = proxy.get("error", "proxy_reconcile_failed")
                    return failure(
                        code if isinstance(code, str) else "proxy_reconcile_failed"
                    )
                if not require_health:
                    # A regeneration stage can legitimately leave a daemon
                    # subsystem (location) pending restart; the caller owns
                    # completing that promotion before its own health gate.
                    return {
                        "ok": True,
                        "healthDeferred": True,
                        "daemonReinstated": reinstated,
                        "port": self.lease.rootd_port,
                    }
                health = client.health(timeout=remaining(10.0))
                if isinstance(health, dict) and health.get("ok") is True:
                    return {
                        "ok": True,
                        "daemonReinstated": reinstated,
                        "port": self.lease.rootd_port,
                    }
            if reinstated or remaining() <= 0:
                break
            started = self._rootd_exec(
                "am startservice --user 0 -n dev.xenoid.daemon/.XenoidDaemonService",
                token,
                deadline=deadline,
            )
            if (
                started is not None
                and started.get("ok") is True
                and started.get("exitCode") == 0
            ):
                reinstated = True
        return failure("soft_reboot_daemon_timeout", daemonReinstated=reinstated)
