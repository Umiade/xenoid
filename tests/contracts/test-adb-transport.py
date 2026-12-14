#!/usr/bin/env python3
"""Deterministic contracts for instance-scoped SSH ADB tunnel transport."""
from __future__ import annotations

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "src"))

from xenoid import backend, config

ID_A = "10000000-0000-4000-8000-000000000001"
ID_B = "10000000-0000-4000-8000-000000000002"
TX_A = "20000000-0000-4000-8000-000000000001"
TX_B = "20000000-0000-4000-8000-000000000002"
SSH_BIN = "/usr/bin/ssh"
ADB_BIN = "/usr/bin/adb"
DOCKER_BIN = "/usr/bin/docker"
ENDPOINT_A = "ssh://operator@192.0.2.10:2222"
ENDPOINT_B = "ssh://operator@192.0.2.20:2222"
CONTAINER_ID_A = "a" * 64


class ContractFailure(AssertionError):
    pass


Case = Callable[[], None]
CASES: dict[str, Case] = {}


def contract_case(name: str) -> Callable[[Case], Case]:
    def register(function: Case) -> Case:
        if name in CASES:
            raise RuntimeError(f"duplicate contract case: {name}")
        CASES[name] = function
        return function

    return register


def require(condition: bool, message: str = "contract assertion failed") -> None:
    if not condition:
        raise ContractFailure(message)


def expect_instance_error(fn: Callable[[], Any], expected_code: str) -> config.InstanceError:
    try:
        fn()
    except config.InstanceError as exc:
        require(
            exc.code == expected_code,
            f"expected InstanceError({expected_code!r}), got {exc.code!r}: {exc}",
        )
        return exc
    raise ContractFailure(f"expected InstanceError({expected_code!r}), succeeded instead")


@contextmanager
def roots() -> Iterator[tuple[Path, Path]]:
    with tempfile.TemporaryDirectory(prefix="xenoid-adb-transport-") as directory:
        root = Path(directory).resolve()
        project = root / "project"
        state = root / "state"
        (project / "src" / "xenoid").mkdir(parents=True)
        with mock.patch.object(config, "_port_available", return_value=True):
            yield project, state


@contextmanager
def fixed_uuids(*values: str) -> Iterator[None]:
    sequence = [uuid.UUID(value) for value in values]
    with mock.patch.object(config.uuid, "uuid4", side_effect=sequence):
        yield


def init_instance(
    project: Path,
    state: Path,
    name: str,
    *,
    docker_context: str = "",
) -> tuple[config.InstanceContext, config.XenoidConfig, config.InstanceLease]:
    context, cfg, lease = config.initialize_instance(
        name,
        project_root=project,
        state_home=state,
        env={},
    )
    if docker_context:
        cfg = replace(cfg, docker_context=docker_context)
    return context, cfg, lease


def write_tunnel_record(
    state_root: Path,
    payload: bytes,
    *,
    mode: int = 0o600,
) -> Path:
    path = state_root / backend._ADB_TUNNEL_RECORD_NAME
    path.write_bytes(payload)
    os.chmod(path, mode)
    return path


def valid_record_dict(
    runtime: backend.RuntimeManager,
    *,
    endpoint: str = ENDPOINT_A,
    pid: int = 41001,
    process_start: str = "darwin:1700000000.123456",
    process_uid: Optional[int] = None,
    ssh_argv: Optional[list[str]] = None,
    host_adb_port: Optional[int] = None,
    instance_id: Optional[str] = None,
) -> dict[str, Any]:
    port = runtime.lease.host_adb_port if host_adb_port is None else host_adb_port
    canonical, ssh_target, ssh_port = backend._parse_ssh_docker_endpoint(endpoint)
    argv = (
        ssh_argv
        if ssh_argv is not None
        else backend._build_adb_tunnel_ssh_argv(
            ssh_bin=SSH_BIN,
            ssh_target=ssh_target,
            ssh_port=ssh_port,
            host_adb_port=port,
        )
    )
    return {
        "schema": backend._ADB_TUNNEL_SCHEMA,
        "instanceId": runtime.context.instance_id if instance_id is None else instance_id,
        "endpoint": canonical,
        "hostAdbPort": port,
        "sshArgv": argv,
        "pid": pid,
        "processUid": os.getuid() if process_uid is None else process_uid,
        "processStart": process_start,
    }


def owned_container_dict(
    runtime: backend.RuntimeManager,
    container_id: str = CONTAINER_ID_A,
    *,
    running: bool = True,
) -> dict[str, Any]:
    return {
        "Id": container_id,
        "Name": f"/{runtime.lease.container_name}",
        "State": {"Running": running},
        "Config": {"Labels": dict(runtime.lease.owner_labels)},
        "NetworkSettings": {
            "Ports": {
                f"{runtime.lease.android_adb_port}/tcp": [
                    {
                        "HostIp": "127.0.0.1",
                        "HostPort": str(runtime.lease.host_adb_port),
                    }
                ]
            }
        },
        "Mounts": [
            {
                "Type": "volume",
                "Name": runtime.lease.volume_name,
                "Destination": "/data",
            }
        ],
    }


class FakeSshProcess:
    """Deterministic fake Popen handle backed by FakeOs."""

    def __init__(
        self,
        fake_os: "FakeOs",
        pid: int,
        argv: list[str],
        *,
        exit_code_immediately: Optional[int] = None,
        listen_port: Optional[int] = None,
        listen_after_polls: int = 0,
        ignore_sigterm: bool = False,
        ignore_sigkill: bool = False,
    ):
        self._os = fake_os
        self.pid = pid
        self.argv = list(argv)
        self._exit_code = exit_code_immediately
        self._listen_port = listen_port
        self._listen_after_polls = listen_after_polls
        self._polls = 0
        self.ignore_sigterm = ignore_sigterm
        self.ignore_sigkill = ignore_sigkill
        self.terminated = False
        self.killed = False
        self.waited = False
        if exit_code_immediately is None:
            self._os.register_process(
                pid=pid,
                uid=os.getuid(),
                start_id=f"fake:{100000 + pid}",
                argv=tuple(argv),
                ignore_sigterm=ignore_sigterm,
                ignore_sigkill=ignore_sigkill,
            )
            if listen_port is not None and listen_after_polls <= 0:
                self._os.bind_port(listen_port, owner_pid=pid)

    def poll(self) -> Optional[int]:
        if self._exit_code is not None:
            return self._exit_code
        if not self._os.is_alive(self.pid):
            self._exit_code = -signal.SIGTERM
            return self._exit_code
        self._polls += 1
        if (
            self._listen_port is not None
            and self._polls >= self._listen_after_polls
            and not self._os.is_listening(self._listen_port)
        ):
            self._os.bind_port(self._listen_port, owner_pid=self.pid)
        return None

    def terminate(self) -> None:
        self.terminated = True
        if self._exit_code is None:
            self._os.deliver_signal(self.pid, signal.SIGTERM)
            if not self._os.is_alive(self.pid):
                self._exit_code = -signal.SIGTERM

    def kill(self) -> None:
        self.killed = True
        if self._exit_code is None:
            self._os.deliver_signal(self.pid, signal.SIGKILL)
            if not self._os.is_alive(self.pid):
                self._exit_code = -signal.SIGKILL

    def wait(self, timeout: Optional[float] = None) -> int:
        del timeout
        self.waited = True
        if self._exit_code is not None:
            return self._exit_code
        if not self._os.is_alive(self.pid):
            self._exit_code = 0
            return 0
        raise subprocess.TimeoutExpired(self.argv, 0.1)


class FakeOs:
    """In-memory fake process table, loopback port table, and signal/reap recorder."""

    def __init__(self) -> None:
        self.next_pid = 41000
        self.processes: dict[int, dict[str, Any]] = {}
        self.ports: dict[int, Optional[int]] = {}  # port -> owner_pid (None = external listener)
        self.spawned: list[list[str]] = []
        self.spawned_procs: list[FakeSshProcess] = []
        self.signals_sent: list[tuple[int, int]] = []
        self.reap_calls: list[int] = []
        self.spawn_behavior: Optional[Callable[[list[str], int], FakeSshProcess]] = None

    def register_process(
        self,
        *,
        pid: int,
        uid: int,
        start_id: str,
        argv: tuple[str, ...],
        inspectable: bool = True,
        ignore_sigterm: bool = False,
        ignore_sigkill: bool = False,
    ) -> None:
        self.processes[pid] = {
            "pid": pid,
            "uid": uid,
            "start_id": start_id,
            "argv": tuple(argv),
            "inspectable": inspectable,
            "ignore_sigterm": ignore_sigterm,
            "ignore_sigkill": ignore_sigkill,
        }

    def bind_port(self, port: int, *, owner_pid: Optional[int] = None) -> None:
        self.ports[port] = owner_pid

    def release_port(self, port: int) -> None:
        self.ports.pop(port, None)

    def is_alive(self, pid: int) -> bool:
        return pid in self.processes

    def is_listening(self, port: int) -> bool:
        return port in self.ports

    def is_available(self, port: int) -> bool:
        return port not in self.ports

    def inspect(self, pid: int) -> Optional[backend._ProcessIdentity]:
        entry = self.processes.get(pid)
        if entry is None or not entry["inspectable"]:
            return None
        return backend._ProcessIdentity(
            pid=pid,
            uid=entry["uid"],
            start_id=entry["start_id"],
            argv=entry["argv"],
        )

    def deliver_signal(self, pid: int, sig: int) -> None:
        self.signals_sent.append((pid, sig))
        if sig == 0:
            if pid not in self.processes:
                raise ProcessLookupError(pid)
            return
        entry = self.processes.get(pid)
        if entry is None:
            raise ProcessLookupError(pid)
        if sig == signal.SIGTERM and entry["ignore_sigterm"]:
            return
        if sig == signal.SIGKILL and entry["ignore_sigkill"]:
            return
        self.processes.pop(pid, None)
        for port, owner in list(self.ports.items()):
            if owner == pid:
                self.ports.pop(port, None)

    def reap(self, pid: int, start_id: str) -> None:
        self.reap_calls.append(pid)
        with backend._LOCAL_SPAWNED_TUNNELS_LOCK:
            backend._LOCAL_SPAWNED_TUNNELS.discard((pid, start_id))

    def spawn(self, argv: list[str]) -> FakeSshProcess:
        self.spawned.append(list(argv))
        self.next_pid += 1
        pid = self.next_pid
        if self.spawn_behavior is not None:
            proc = self.spawn_behavior(argv, pid)
        else:
            port = _extract_forward_port(argv)
            proc = FakeSshProcess(self, pid, argv, listen_port=port)
        self.spawned_procs.append(proc)
        return proc

    @contextmanager
    def patch_backend(self, *, which_map: Optional[dict[str, Optional[str]]] = None) -> Iterator[None]:
        mapping = {"ssh": SSH_BIN, "adb": ADB_BIN, "docker": DOCKER_BIN}
        if which_map is not None:
            mapping.update(which_map)

        def fake_which(name: str) -> Optional[str]:
            return mapping.get(name)

        def fake_kill(pid: int, sig: int) -> None:
            self.deliver_signal(pid, sig)

        with mock.patch.object(backend, "which", side_effect=fake_which), \
             mock.patch.object(backend, "_inspect_live_process", side_effect=self.inspect), \
             mock.patch.object(backend, "_pid_exists", side_effect=self.is_alive), \
             mock.patch.object(backend, "_tcp_loopback_port_listening", side_effect=lambda port, timeout=0.5: self.is_listening(port)), \
             mock.patch.object(backend, "_tcp_loopback_port_available", side_effect=self.is_available), \
             mock.patch.object(backend, "_reap_child_nohang", side_effect=self.reap), \
             mock.patch.object(backend.RuntimeManager, "_spawn_adb_tunnel_process", side_effect=lambda _self, argv: self.spawn(argv), autospec=True), \
             mock.patch.object(backend.os, "kill", side_effect=fake_kill):
            yield


def _extract_forward_port(argv: list[str]) -> int:
    idx = argv.index("-L")
    spec = argv[idx + 1]
    return int(spec.split(":")[1])


def _make_fake_challenge_holder(pid_text: str, netns: str) -> Any:
    """Fake Popen returned for docker exec challenge holder in verify_adb_instance_target."""
    read_fd, write_fd = os.pipe()
    os.write(write_fd, f"{pid_text}|{netns}\n".encode("ascii"))
    os.close(write_fd)
    stdout = os.fdopen(read_fd, "r", encoding="utf-8")

    class _FakeStdin:
        def close(self) -> None:
            pass

    class _FakeHolder:
        def __init__(self) -> None:
            self.stdin = _FakeStdin()
            self.stdout = stdout
            self.stderr = None

        def poll(self) -> Optional[int]:
            return None

        def wait(self, timeout: Optional[float] = None) -> int:
            del timeout
            stdout.close()
            return 0

        def kill(self) -> None:
            stdout.close()

    return _FakeHolder()


@contract_case("colimaProfilesPinnedToDockerContext")
def colima_profiles_pinned_to_docker_context() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        ctx_default, cfg_default, lease_default = init_instance(project, state, "default")
        ctx_compat, cfg_compat, lease_compat = init_instance(
            project, state, "compat", docker_context="colima-xenoid-compat"
        )
        rt_default = backend.RuntimeManager(
            ctx_default, replace(cfg_default, backend="colima-docker"), lease_default
        )
        rt_compat = backend.RuntimeManager(
            ctx_compat, replace(cfg_compat, backend="colima-docker"), lease_compat
        )
        colima = "/usr/bin/colima"
        endpoint = "unix:///var/run/docker.sock"
        with mock.patch.object(rt_default, "docker_endpoint_host", return_value=endpoint), \
             mock.patch.object(rt_compat, "docker_endpoint_host", return_value=endpoint), \
             mock.patch.object(backend, "which", side_effect=lambda name: colima if name == "colima" else None), \
             mock.patch.object(backend, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run_mock:
            require(rt_compat.docker_env()["DOCKER_CONTEXT"] == "colima-xenoid-compat")
            require(rt_default._binder_probe_command()[:5] == [colima, "--profile", "default", "ssh", "--"])
            require(rt_compat.build_kmod_command() == [
                str(project / "scripts" / "build-kmod.sh"),
                "--colima", "--colima-profile", "xenoid-compat",
            ])
            require(rt_default.build_ebpf_command() == [
                str(project / "scripts" / "build-ebpf.sh"),
                "--colima", "--colima-profile", "default",
            ])
            require(rt_compat.ebpf_action_command("status") == [
                str(project / "runtime" / "engine" / "load-ebpf.sh"),
                "--colima", "--colima-profile", "xenoid-compat", "status",
            ])
            script_env = rt_compat.engine_script_env()
            require(script_env["XENOID_DOCKER_CONTEXT"] == "colima-xenoid-compat")
            require(script_env["XENOID_COLIMA_PROFILE"] == "xenoid-compat")
            require(rt_compat.colima_start_command()[:4] == ["colima", "start", "--profile", "xenoid-compat"])
            require(rt_compat._proxy_transport_prefix() == [colima, "--profile", "xenoid-compat", "ssh", "--", "sudo", "-n", "--"])
            rt_compat._engine_host_shell("true")
            require(run_mock.call_args.args[0] == [
                colima, "--profile", "xenoid-compat", "ssh", "--",
                "sudo", "-n", "sh", "-c", "true",
            ])


@contract_case("localContextNoOp")
def local_context_no_op() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        ctx_empty, cfg_empty, lease_empty = init_instance(project, state, "default")
        ctx_unix, cfg_unix, lease_unix = init_instance(project, state, "local-colima", docker_context="colima")
        rt_empty = backend.RuntimeManager(ctx_empty, cfg_empty, lease_empty)
        rt_unix = backend.RuntimeManager(ctx_unix, cfg_unix, lease_unix)

        fake_os = FakeOs()
        adb_cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            del kwargs
            adb_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        with fake_os.patch_backend(), \
             mock.patch.object(backend, "run", side_effect=fake_run), \
             mock.patch.object(rt_empty, "_owned_container", return_value=(True, "")), \
             mock.patch.object(rt_unix, "_owned_container", return_value=(True, "")), \
             mock.patch.object(rt_unix, "docker_endpoint_host", return_value="unix:///var/run/docker.sock"):
            res_empty = rt_empty.ensure_adb_tunnel()
            require(res_empty == {"ok": True, "required": False, "transport": "local"})
            res_unix = rt_unix.ensure_adb_tunnel()
            require(res_unix == {"ok": True, "required": False, "transport": "local"})

            adb_res = rt_unix.adb(["shell", "getprop", "ro.build.version.release"])
            require(adb_res["ok"] is True)
            require(adb_cmds == [[ADB_BIN, "-s", rt_unix.adb_target, "shell", "getprop", "ro.build.version.release"]])

            close_res = rt_unix.close_adb_tunnel()
            require(close_res == {"ok": True, "closed": False, "present": False})

        require(fake_os.spawned == [], "local contexts must never spawn ssh")
        require(not (ctx_empty.state_root / backend._ADB_TUNNEL_RECORD_NAME).exists())
        require(not (ctx_empty.state_root / backend._ADB_TUNNEL_LOCK_NAME).exists())
        require(not (ctx_unix.state_root / backend._ADB_TUNNEL_RECORD_NAME).exists())
        require(not (ctx_unix.state_root / backend._ADB_TUNNEL_LOCK_NAME).exists())


@contract_case("initialSpawnAndArgvAndMetadataContract")
def initial_spawn_and_argv_and_metadata_contract() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        require(lease.host_adb_port != 5555)
        rt = backend.RuntimeManager(ctx, cfg, lease)

        fake_os = FakeOs()
        adb_cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            del kwargs
            adb_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "uid=0(root)\n", "")

        with fake_os.patch_backend(), \
             mock.patch.object(backend, "run", side_effect=fake_run), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A), \
             mock.patch.object(rt, "_owned_container", return_value=(True, "")):
            # Global and disconnect commands must not spawn a tunnel.
            ver = rt.adb(["version"])
            require(ver["ok"] is True and fake_os.spawned == [])
            disc = rt.adb(["disconnect"])
            require(disc["ok"] is True and fake_os.spawned == [])

            # Ordinary instance ADB command must establish the tunnel first.
            shell = rt.adb(["shell", "id"])
            require(shell["ok"] is True)
            require(len(fake_os.spawned) == 1)
            argv = fake_os.spawned[0]
            port = lease.host_adb_port
            expected_argv = [
                SSH_BIN,
                "-N",
                "-T",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ExitOnForwardFailure=yes",
                "-o", "ControlMaster=no",
                "-o", "ControlPath=none",
                "-o", "ControlPersist=no",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=3",
                "-o", "ConnectTimeout=10",
                "-L", f"127.0.0.1:{port}:127.0.0.1:{port}",
                "-p", "2222",
                "--",
                "operator@192.0.2.10",
            ]
            require(argv == expected_argv, f"unexpected ssh argv: {argv}")
            require(adb_cmds[-1] == [ADB_BIN, "-s", f"127.0.0.1:{port}", "shell", "id"])

        record_path = ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME
        info = record_path.lstat()
        require(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode))
        require(info.st_uid == os.getuid())
        require(info.st_nlink == 1)
        require(stat.S_IMODE(info.st_mode) == 0o600)
        require(0 < info.st_size <= backend._ADB_TUNNEL_MAX_RECORD_BYTES)
        tmp_leftovers = list(ctx.state_root.glob(f".{backend._ADB_TUNNEL_RECORD_NAME}.*.tmp"))
        require(tmp_leftovers == [], f"leftover temp files: {tmp_leftovers}")

        stored = json.loads(record_path.read_text(encoding="utf-8"))
        require(set(stored.keys()) == backend._ADB_TUNNEL_RECORD_KEYS)
        require(stored["schema"] == backend._ADB_TUNNEL_SCHEMA)
        require(stored["instanceId"] == ctx.instance_id)
        require(stored["endpoint"] == ENDPOINT_A)
        require(stored["hostAdbPort"] == lease.host_adb_port)
        require(stored["sshArgv"] == expected_argv)
        require(stored["pid"] == fake_os.spawned_procs[0].pid)
        require(stored["processUid"] == os.getuid())
        require(stored["processStart"] == f"fake:{100000 + fake_os.spawned_procs[0].pid}")


@contract_case("crossProcessReuse")
def cross_process_reuse() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt1 = backend.RuntimeManager(ctx, cfg, lease)
        fake_os = FakeOs()

        with fake_os.patch_backend(), \
             mock.patch.object(rt1, "docker_endpoint_host", return_value=ENDPOINT_A):
            first = rt1.ensure_adb_tunnel()
            require(first["ok"] is True and first["reused"] is False)
            first_pid = first["pid"]

        # Simulate a second independent CLI invocation with a fresh RuntimeManager.
        rt2 = backend.RuntimeManager(ctx, cfg, lease)
        with fake_os.patch_backend(), \
             mock.patch.object(rt2, "docker_endpoint_host", return_value=ENDPOINT_A):
            second = rt2.ensure_adb_tunnel()
            require(second["ok"] is True and second["reused"] is True)
            require(second["pid"] == first_pid)
            require(len(fake_os.spawned) == 1, "cross-process reuse must not spawn a second ssh")


@contract_case("verifyAdbInstanceTargetChallengeAndTcpAloneInsufficient")
def verify_adb_instance_target_challenge_and_tcp_alone_insufficient() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        fake_os = FakeOs()
        container = owned_container_dict(rt, CONTAINER_ID_A, running=True)
        captured_nonce: list[str] = []
        observed_order: list[str] = []

        def fake_popen(cmd: list[str], **kwargs: Any) -> Any:
            del kwargs
            require(cmd[-2] == "xenoid-adb-challenge")
            captured_nonce.append(cmd[-1])
            observed_order.append("docker_exec_challenge")
            return _make_fake_challenge_holder("2468", "net:[4026532999]")

        def make_adb_run(*, challenge_mode: str) -> Callable[..., subprocess.CompletedProcess[str]]:
            def _run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                del kwargs
                if cmd[:2] == [ADB_BIN, "connect"]:
                    require(fake_os.is_listening(lease.host_adb_port), "tunnel must listen before adb connect")
                    observed_order.append("adb_connect")
                    return subprocess.CompletedProcess(cmd, 0, f"connected to {rt.adb_target}\n", "")
                if cmd[:4] == [ADB_BIN, "-s", rt.adb_target, "get-state"]:
                    observed_order.append("adb_get_state")
                    if challenge_mode == "offline":
                        return subprocess.CompletedProcess(cmd, 1, "", "error: device offline\n")
                    return subprocess.CompletedProcess(cmd, 0, "device\n", "")
                if cmd[:4] == [ADB_BIN, "-s", rt.adb_target, "shell"] and "cmdline" in cmd[4]:
                    observed_order.append("adb_challenge_read")
                    if challenge_mode == "wrong_nonce":
                        return subprocess.CompletedProcess(cmd, 0, "sh -c ... deadbeef\nNET=net:[4026532999]\n", "")
                    if challenge_mode == "wrong_netns":
                        return subprocess.CompletedProcess(cmd, 0, f"sh -c ... {captured_nonce[-1]}\nNET=net:[4026530001]\n", "")
                    return subprocess.CompletedProcess(cmd, 0, f"sh -c ... {captured_nonce[-1]}\nNET=net:[4026532999]\n", "")
                if cmd[:6] == [ADB_BIN, "-s", rt.adb_target, "shell", "getprop", "sys.boot_completed"]:
                    observed_order.append("adb_boot_check")
                    return subprocess.CompletedProcess(cmd, 0, "1\n", "")
                raise AssertionError(f"unexpected command: {cmd}")

            return _run

        with fake_os.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A), \
             mock.patch.object(rt, "_owned_container_record", return_value=(container, "")), \
             mock.patch.object(backend.subprocess, "Popen", side_effect=fake_popen):
            with mock.patch.object(backend, "run", side_effect=make_adb_run(challenge_mode="ok")):
                verified = rt.verify_adb_instance_target(require_booted=True)
            require(verified["ok"] is True)
            require(verified["containerId"] == CONTAINER_ID_A)
            require(verified["netns"] == "net:[4026532999]")
            require(verified["adbTransport"] == "ssh-forward")
            require(
                observed_order == ["adb_connect", "adb_get_state", "docker_exec_challenge", "adb_challenge_read", "adb_boot_check"],
                f"unexpected call order: {observed_order}",
            )

            # TCP connect + live tunnel alone is NOT readiness: wrong nonce must fail closed.
            with mock.patch.object(backend, "run", side_effect=make_adb_run(challenge_mode="wrong_nonce")):
                expect_instance_error(lambda: rt.verify_adb_instance_target(), "adb_instance_mismatch")

            # Wrong container netns must also fail closed even when nonce is echoed.
            with mock.patch.object(backend, "run", side_effect=make_adb_run(challenge_mode="wrong_netns")):
                expect_instance_error(lambda: rt.verify_adb_instance_target(), "adb_instance_mismatch")

            # Listening TCP tunnel without a live ADB device must fail closed.
            with mock.patch.object(backend, "run", side_effect=make_adb_run(challenge_mode="offline")):
                expect_instance_error(lambda: rt.verify_adb_instance_target(), "runtime_unavailable")


@contract_case("staleAndMismatchedRecordsFailClosed")
def stale_and_mismatched_records_fail_closed() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        fake_os = FakeOs()
        rec_path = ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME

        with fake_os.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            # 1. Stale dead PID fails closed on ensure without spawning or signaling.
            stale = valid_record_dict(rt, pid=49999)
            write_tunnel_record(ctx.state_root, json.dumps(stale).encode("ascii"))
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_stale")
            require(fake_os.spawned == [] and fake_os.signals_sent == [])
            rec_path.unlink()

            # 2. Mismatched instanceId fails closed on both ensure and close, leaving file untouched.
            wrong_instance = valid_record_dict(rt, instance_id=ID_A)
            write_tunnel_record(ctx.state_root, json.dumps(wrong_instance).encode("ascii"))
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_ownership_mismatch")
            expect_instance_error(lambda: rt.close_adb_tunnel(), "adb_tunnel_ownership_mismatch")
            require(rec_path.exists())
            rec_path.unlink()

            # 3. Mismatched hostAdbPort fails closed on both ensure and close.
            wrong_port = valid_record_dict(rt, host_adb_port=lease.host_adb_port + 50)
            write_tunnel_record(ctx.state_root, json.dumps(wrong_port).encode("ascii"))
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_port_conflict")
            expect_instance_error(lambda: rt.close_adb_tunnel(), "adb_tunnel_port_conflict")
            rec_path.unlink()

            # 4. Mismatched/tampered sshArgv fails closed on both ensure and close.
            tampered_argv = valid_record_dict(rt, ssh_argv=[SSH_BIN, "-L", f"0.0.0.0:{lease.host_adb_port}:127.0.0.1:{lease.host_adb_port}", "operator@192.0.2.10"])
            write_tunnel_record(ctx.state_root, json.dumps(tampered_argv).encode("ascii"))
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_argv_mismatch")
            expect_instance_error(lambda: rt.close_adb_tunnel(), "adb_tunnel_argv_mismatch")
            rec_path.unlink()

            # 5. File security: symlink at record path fails closed and never touches target.
            decoy = project / "decoy.json"
            decoy.write_text('{"keep":true}\n', encoding="utf-8")
            os.chmod(decoy, 0o600)
            rec_path.symlink_to(decoy)
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            expect_instance_error(lambda: rt.close_adb_tunnel(), "adb_tunnel_state_invalid")
            require(decoy.read_text(encoding="utf-8") == '{"keep":true}\n')
            rec_path.unlink()

            # 6. File security: permissive mode 0o644 fails closed.
            write_tunnel_record(ctx.state_root, json.dumps(stale).encode("ascii"), mode=0o644)
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            rec_path.unlink()

            # 7. File security: hardlink (st_nlink > 1) fails closed.
            write_tunnel_record(ctx.state_root, json.dumps(stale).encode("ascii"), mode=0o600)
            hardlink = ctx.state_root / "hardlink-record.json"
            os.link(rec_path, hardlink)
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            hardlink.unlink()
            rec_path.unlink()

            # 8. File security: oversized (> 16 KiB), empty, corrupt JSON, duplicate JSON keys fail closed.
            write_tunnel_record(ctx.state_root, b" " * (backend._ADB_TUNNEL_MAX_RECORD_BYTES + 1))
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            write_tunnel_record(ctx.state_root, b"")
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            write_tunnel_record(ctx.state_root, b"{not-json")
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            write_tunnel_record(ctx.state_root, b'{"schema":"a","schema":"b"}')
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            rec_path.unlink()

            # 9. File security: symlinked lock file fails closed.
            lock_path = ctx.state_root / backend._ADB_TUNNEL_LOCK_NAME
            if lock_path.exists():
                lock_path.unlink()
            lock_path.symlink_to(decoy)
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            lock_path.unlink()

            # 10. File security: permissive state_root mode 0o755 fails closed.
            os.chmod(ctx.state_root, 0o755)
            try:
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            finally:
                os.chmod(ctx.state_root, 0o700)

            # 11. File security: symlinked state_root fails closed.
            real_state = ctx.state_root
            moved_state = real_state.parent / f"{real_state.name}.moved"
            real_state.rename(moved_state)
            real_state.symlink_to(moved_state)
            try:
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            finally:
                real_state.unlink()
                moved_state.rename(real_state)

            # 12. File security: record owned by another UID fails closed.
            write_tunnel_record(ctx.state_root, json.dumps(stale).encode("ascii"), mode=0o600)
            real_stat = os.stat
            def foreign_owner_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
                res = real_stat(path, *args, **kwargs)
                if path == backend._ADB_TUNNEL_RECORD_NAME:
                    return SimpleNamespace(
                        st_mode=res.st_mode,
                        st_uid=os.getuid() + 1,
                        st_nlink=res.st_nlink,
                        st_size=res.st_size,
                        st_dev=res.st_dev,
                        st_ino=res.st_ino,
                    )
                return res
            with mock.patch.object(backend.os, "stat", side_effect=foreign_owner_stat):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_state_invalid")
            rec_path.unlink()

            # 13. Linux /proc/<pid>/stat parser handles spaces/parens in comm and rejects zombies.
            parsed_ok = backend._parse_linux_proc_stat(
                "1234 (ssh tunnel (1)) S 1 1234 1234 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 9876543 100 10"
            )
            require(parsed_ok == ("S", "9876543"), f"unexpected stat parse: {parsed_ok}")
            parsed_zombie = backend._parse_linux_proc_stat(
                "1234 (ssh) Z 1 1234 1234 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 9876543 100 10"
            )
            require(parsed_zombie is None, "zombie process must not be treated as live")

            require(fake_os.spawned == [] and fake_os.signals_sent == [])


@contract_case("pidReuseRefusalNeverSignalsOrReapsUnrelatedPid")
def pid_reuse_refusal_never_signals_or_reaps_unrelated_pid() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        rec_path = ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME

        # Variant A: same argv and uid, different processStart (classic PID recycling).
        fake_os = FakeOs()
        rec = valid_record_dict(rt, pid=42420, process_start="fake:1000")
        fake_os.register_process(
            pid=42420,
            uid=os.getuid(),
            start_id="fake:2000",
            argv=tuple(rec["sshArgv"]),
        )
        fake_os.bind_port(lease.host_adb_port, owner_pid=None)
        write_tunnel_record(ctx.state_root, json.dumps(rec).encode("ascii"))
        with fake_os.patch_backend(), mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_pid_mismatch")
            require(fake_os.signals_sent == [] and fake_os.reap_calls == [] and fake_os.spawned == [])
            closed = rt.close_adb_tunnel()
            require(closed["ok"] is True and closed["closed"] is False and closed["pidReused"] is True and closed["recordRemoved"] is True)
            require(fake_os.signals_sent == [] and fake_os.reap_calls == [])
            require(fake_os.is_alive(42420), "unrelated PID must never be killed")
            require(not rec_path.exists())

        # Variant B: same processStart and uid, different argv.
        fake_os_b = FakeOs()
        fake_os_b.register_process(
            pid=42421,
            uid=os.getuid(),
            start_id="fake:1000",
            argv=("/bin/sleep", "3600"),
        )
        rec_b = valid_record_dict(rt, pid=42421, process_start="fake:1000")
        write_tunnel_record(ctx.state_root, json.dumps(rec_b).encode("ascii"))
        with fake_os_b.patch_backend(), mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_pid_mismatch")
            closed_b = rt.close_adb_tunnel()
            require(closed_b["pidReused"] is True and closed_b["closed"] is False)
            require(fake_os_b.signals_sent == [] and fake_os_b.reap_calls == [])
            require(fake_os_b.is_alive(42421))

        # Variant C: PID owned by another UID (uninspectable / EPERM, _pid_exists True).
        fake_os_c = FakeOs()
        fake_os_c.register_process(
            pid=42422,
            uid=0,
            start_id="fake:9999",
            argv=("/usr/sbin/other",),
            inspectable=False,
        )
        rec_c = valid_record_dict(rt, pid=42422, process_start="fake:1000")
        write_tunnel_record(ctx.state_root, json.dumps(rec_c).encode("ascii"))
        with fake_os_c.patch_backend(), mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_pid_mismatch")
            closed_c = rt.close_adb_tunnel()
            require(closed_c["pidReused"] is True and closed_c["closed"] is False)
            require(fake_os_c.signals_sent == [] and fake_os_c.reap_calls == [])
            require(fake_os_c.is_alive(42422))

        # Variant D: Real host OS process inspection proves an unrelated real child stays untouched.
        unrelated = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            real_ident = backend._inspect_live_process(unrelated.pid)
            require(real_ident is not None, "host OS process inspector must inspect our live child")
            require(real_ident.uid == os.getuid())
            require(real_ident.argv[0] == sys.executable)
            rec_real = valid_record_dict(rt, pid=unrelated.pid, process_start=real_ident.start_id)
            write_tunnel_record(ctx.state_root, json.dumps(rec_real).encode("ascii"))
            with mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A), \
                 mock.patch.object(backend, "which", side_effect=lambda name: SSH_BIN if name == "ssh" else None):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_pid_mismatch")
                require(unrelated.poll() is None, "unrelated real child must remain alive after ensure refusal")
                closed_real = rt.close_adb_tunnel()
                require(closed_real["ok"] is True and closed_real["closed"] is False and closed_real["pidReused"] is True)
                require(unrelated.poll() is None, "unrelated real child must remain alive after cleanup")
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)


@contract_case("endpointAndPortConflictsFailClosed")
def endpoint_and_port_conflicts_fail_closed() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        ctx_def, cfg_def, lease_def = init_instance(project, state, "default", docker_context="ssh-compat")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        fake_os = FakeOs()

        with fake_os.patch_backend():
            # 1. Live tunnel exists for ENDPOINT_A; switching context to ENDPOINT_B fails closed.
            with mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
                spawned = rt.ensure_adb_tunnel()
                require(spawned["ok"] is True)
                pid_a = spawned["pid"]
            with mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_B):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_endpoint_conflict")
                require(fake_os.is_alive(pid_a), "endpoint conflict must not kill existing tunnel")
                require(len(fake_os.spawned) == 1)

            # 2. Live matching tunnel exists, but loopback port is no longer listening.
            fake_os.release_port(lease.host_adb_port)
            with mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_not_listening")
            # Clean up record for subsequent port conflict tests.
            closed = rt.close_adb_tunnel()
            require(closed["ok"] is True and closed["closed"] is True)

            # 3. Local port occupied by another process before spawn -> fail closed.
            fake_os.bind_port(lease.host_adb_port, owner_pid=None)
            with mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_port_conflict")
            require(len(fake_os.spawned) == 1)
            require(not (ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME).exists())
            fake_os.release_port(lease.host_adb_port)

            # 4. Invalid / secret-bearing / non-ssh endpoints rejected fail-closed.
            credential = "fixture-value"
            bad_endpoints = (
                ("ssh://user:" + credential + "@192.0.2.10:2222", "adb_tunnel_endpoint_invalid"),
                ("ssh://user:@192.0.2.10:2222", "adb_tunnel_endpoint_invalid"),
                ("ssh://-oProxyCommand=id@192.0.2.10", "adb_tunnel_endpoint_invalid"),
                ("ssh://-evilhost:2222", "adb_tunnel_endpoint_invalid"),
                ("ssh://user@192.0.2.10:2222/extra", "adb_tunnel_endpoint_invalid"),
                ("ssh://user@192.0.2.10:2222?k=v", "adb_tunnel_endpoint_invalid"),
                ("ssh://user@192.0.2.10:", "adb_tunnel_endpoint_invalid"),
                ("tcp://192.0.2.10:2375", "resource_conflict"),
                ("http://192.0.2.10:2375", "adb_tunnel_endpoint_invalid"),
                ("", "adb_tunnel_endpoint_unavailable"),
            )
            for bad_endpoint, expected_code in bad_endpoints:
                with mock.patch.object(rt, "docker_endpoint_host", return_value=bad_endpoint):
                    expect_instance_error(lambda: rt.ensure_adb_tunnel(), expected_code)

        # 5. Real loopback TCP bind conflict probe detects an actual bound socket.
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        try:
            busy_port = occupied.getsockname()[1]
            require(backend._tcp_loopback_port_listening(busy_port) is True)
            require(backend._tcp_loopback_port_available(busy_port) is False)
        finally:
            occupied.close()

        # 6. Non-default instance cannot tunnel default port 5555.
        rt_def = backend.RuntimeManager(ctx_def, cfg_def, lease_def)
        require(rt_def.lease.host_adb_port == 5555)
        with fake_os.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            # Force lease port 5555 on non-default only past ensure_instance_lease check.
            bad_lease = SimpleNamespace(**{**lease.__dict__, "host_adb_port": 5555})
            with mock.patch.object(rt, "ensure_instance_lease", return_value=bad_lease), \
                 mock.patch.object(rt, "lease", bad_lease):
                expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_port_conflict")


@contract_case("failedStartupBoundsAndCleansUpSpawnedChild")
def failed_startup_bounds_and_cleans_up_spawned_child() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        rec_path = ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME

        # 1. Missing ssh binary fails closed.
        fake_os = FakeOs()
        with fake_os.patch_backend(which_map={"ssh": None}), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            expect_instance_error(lambda: rt.ensure_adb_tunnel(), "adb_tunnel_unavailable")
            require(not rec_path.exists())

        # 2. SSH exits non-zero during startup (e.g. ExitOnForwardFailure or BatchMode auth failure).
        fake_os_exit = FakeOs()
        fake_os_exit.spawn_behavior = lambda argv, pid: FakeSshProcess(
            fake_os_exit,
            pid,
            argv,
            exit_code_immediately=255,
        )
        with fake_os_exit.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            expect_instance_error(lambda: rt.ensure_adb_tunnel(timeout=0.5), "adb_tunnel_start_failed")
            require(len(fake_os_exit.spawned_procs) == 1)
            require(fake_os_exit.spawned_procs[0].waited is True)
            require(not rec_path.exists())

        # 3. SSH hangs without ever opening local listener -> bounded timeout terminates child.
        fake_os_hang = FakeOs()
        fake_os_hang.spawn_behavior = lambda argv, pid: FakeSshProcess(
            fake_os_hang,
            pid,
            argv,
            listen_port=None,
        )
        with fake_os_hang.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            started = time.monotonic()
            expect_instance_error(lambda: rt.ensure_adb_tunnel(timeout=0.2), "adb_tunnel_start_timeout")
            elapsed = time.monotonic() - started
            require(elapsed < 2.0, f"startup timeout was not bounded: {elapsed:.2f}s")
            hung = fake_os_hang.spawned_procs[0]
            require(hung.terminated is True and not fake_os_hang.is_alive(hung.pid))
            require(not rec_path.exists())

        # 4. adb_wait returns immediately on fatal tunnel error instead of spinning.
        fake_os_busy = FakeOs()
        fake_os_busy.bind_port(lease.host_adb_port, owner_pid=None)
        with fake_os_busy.patch_backend(), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A), \
             mock.patch.object(rt, "_owned_container", return_value=(True, "")), \
             mock.patch.object(backend, "run", return_value=subprocess.CompletedProcess([ADB_BIN], 1, "", "")):
            started = time.monotonic()
            wait_res = rt.adb_wait(timeout_sec=30)
            elapsed = time.monotonic() - started
            require(wait_res["ok"] is False and wait_res["error"] == "adb_port_conflict")
            require(elapsed < 2.0, f"adb_wait spun on fatal tunnel error: {elapsed:.2f}s")


@contract_case("lifecycleCleanupOnStopDeleteRecreateAndSubsequentAdbConnect")
def lifecycle_cleanup_on_stop_delete_recreate_and_subsequent_adb_connect() -> None:
    with roots() as (project, state), fixed_uuids(ID_A, TX_A, ID_B, TX_B):
        init_instance(project, state, "default")
        ctx, cfg, lease = init_instance(project, state, "remote-a", docker_context="ssh-compat")
        rt = backend.RuntimeManager(ctx, cfg, lease)
        rec_path = ctx.state_root / backend._ADB_TUNNEL_RECORD_NAME
        container = owned_container_dict(rt, CONTAINER_ID_A, running=True)
        fake_os = FakeOs()

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            del kwargs
            if cmd[0] == ADB_BIN and len(cmd) >= 2 and cmd[1] == "connect":
                require(fake_os.is_listening(lease.host_adb_port), "tunnel must listen before adb connect")
                return subprocess.CompletedProcess(cmd, 0, f"connected to {rt.adb_target}\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with fake_os.patch_backend(), \
             mock.patch.object(backend, "run", side_effect=fake_run), \
             mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A), \
             mock.patch.object(rt, "docker_base_cmd", return_value=[DOCKER_BIN]), \
             mock.patch.object(rt, "engine_reachable", return_value=True), \
             mock.patch.object(rt, "_owned_container", return_value=(True, "")), \
             mock.patch.object(rt, "_owned_container_record", return_value=(container, "")), \
             mock.patch.object(rt, "_container_has_lease_owner", return_value=True), \
             mock.patch.object(rt, "quarantine_proxy_for_lifecycle", return_value={"ok": True}), \
             mock.patch.object(rt, "proxy_cleanup", return_value={"ok": True}), \
             mock.patch.object(rt, "storage_status", return_value={"ok": True}), \
             mock.patch.object(
                 rt,
                 "shared_protection_manager",
                 return_value=SimpleNamespace(unregister_runtime_scope=lambda _cid: {"ok": True}),
             ):
            # 1. Initial adb_connect spawns tunnel #1.
            c1 = rt.adb_connect()
            require(c1["ok"] is True)
            pid1 = fake_os.spawned_procs[-1].pid
            require(fake_os.is_alive(pid1) and rec_path.exists())

            # 2. stop() closes tunnel #1 and removes metadata.
            stopped = rt.stop()
            require(stopped["ok"] is True and stopped.get("adbTunnelCleanup", {}).get("closed") is True)
            require(not fake_os.is_alive(pid1) and not rec_path.exists())
            require((pid1, signal.SIGTERM) in fake_os.signals_sent)

            # 3. Subsequent adb_connect() after stop() spawns fresh tunnel #2 cleanly.
            c2 = rt.adb_connect()
            require(c2["ok"] is True)
            pid2 = fake_os.spawned_procs[-1].pid
            require(pid2 != pid1 and fake_os.is_alive(pid2) and rec_path.exists())

            # 4. Recreate removal closes tunnel #2 and allows subsequent adb_connect() to spawn tunnel #3.
            recreated = rt.remove_owned_container_for_recreate(expected_container_id=CONTAINER_ID_A)
            require(recreated["ok"] is True)
            require(not fake_os.is_alive(pid2) and not rec_path.exists())
            c3 = rt.adb_connect()
            require(c3["ok"] is True)
            pid3 = fake_os.spawned_procs[-1].pid
            require(pid3 != pid2 and fake_os.is_alive(pid3) and rec_path.exists())

            # 5. delete_owned_runtime(dry_run=True) must NOT close tunnel #3.
            with mock.patch.object(rt, "_inspect_docker_object", return_value=(None, "")):
                dry = rt.delete_owned_runtime(dry_run=True)
                require(dry["ok"] is True and dry["dryRun"] is True)
                require(fake_os.is_alive(pid3) and rec_path.exists())

                # 6. delete_owned_runtime(dry_run=False) closes tunnel #3 and removes metadata.
                deleted = rt.delete_owned_runtime(dry_run=False)
                require(deleted["ok"] is True)
                require(not fake_os.is_alive(pid3) and not rec_path.exists())

            # 7. Idempotent stop / recreate / delete when container is already absent still cleans up leftover tunnel.
            rt.ensure_adb_tunnel()
            pid4 = fake_os.spawned_procs[-1].pid
            require(fake_os.is_alive(pid4))
            with mock.patch.object(rt, "_owned_container_record", return_value=(None, "instance container does not exist")):
                stop_absent = rt.stop()
                require(stop_absent["ok"] is True and stop_absent.get("adbTunnelCleanup", {}).get("closed") is True)
                require(not fake_os.is_alive(pid4) and not rec_path.exists())

                rt.ensure_adb_tunnel()
                pid5 = fake_os.spawned_procs[-1].pid
                rec_absent = rt.remove_owned_container_for_recreate(expected_container_id=CONTAINER_ID_A)
                require(rec_absent["ok"] is True and rec_absent.get("adbTunnelCleanup", {}).get("closed") is True)
                require(not fake_os.is_alive(pid5) and not rec_path.exists())

                rt.ensure_adb_tunnel()
                pid6 = fake_os.spawned_procs[-1].pid
                with mock.patch.object(rt, "_inspect_docker_object", return_value=(None, "")):
                    del_absent = rt.delete_owned_runtime(dry_run=False)
                    require(del_absent["ok"] is True and del_absent.get("adbTunnelCleanup", {}).get("closed") is True)
                    require(not fake_os.is_alive(pid6) and not rec_path.exists())

        # 8. SIGTERM-ignoring owned tunnel escalates to SIGKILL after re-verifying identity;
        #    unkillable owned tunnel fails closed and retains record.
        fake_os_sig = FakeOs()
        fake_os_sig.spawn_behavior = lambda argv, pid: FakeSshProcess(
            fake_os_sig,
            pid,
            argv,
            listen_port=_extract_forward_port(argv),
            ignore_sigterm=True,
        )
        with fake_os_sig.patch_backend(), mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            started = rt.ensure_adb_tunnel()
            pid_sig = started["pid"]
            closed_sig = rt.close_adb_tunnel(timeout=0.3)
            require(closed_sig["ok"] is True and closed_sig["closed"] is True)
            require((pid_sig, signal.SIGTERM) in fake_os_sig.signals_sent)
            require((pid_sig, signal.SIGKILL) in fake_os_sig.signals_sent)
            require(not fake_os_sig.is_alive(pid_sig) and not rec_path.exists())

        fake_os_stuck = FakeOs()
        fake_os_stuck.spawn_behavior = lambda argv, pid: FakeSshProcess(
            fake_os_stuck,
            pid,
            argv,
            listen_port=_extract_forward_port(argv),
            ignore_sigterm=True,
            ignore_sigkill=True,
        )
        with fake_os_stuck.patch_backend(), mock.patch.object(rt, "docker_endpoint_host", return_value=ENDPOINT_A):
            rt.ensure_adb_tunnel()
            expect_instance_error(lambda: rt.close_adb_tunnel(timeout=0.2), "adb_tunnel_stop_failed")
            require(rec_path.exists(), "record must remain when owned tunnel could not be stopped")


def main() -> int:
    passed: list[str] = []
    for name, fn in CASES.items():
        fn()
        passed.append(name)
    print(json.dumps({"ok": True, "suite": "adb-transport-contract", "cases": passed}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
