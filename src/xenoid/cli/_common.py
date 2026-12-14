# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import re
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from typing import (
    Any,
    Iterator,
    Optional,
)

from ..backend import RuntimeManager
from ..config import InstanceError
from ..daemon_client import DaemonClient
from ..human_output import (
    emit_result as _human_emit_result,
    resolve_output_mode,
)
from ..operation_lock import (
    EXPECTED_INSTANCE_ID_ENV,
    OPERATION_LOCK_TIMEOUT_ENV,
    instance_operation_lock,
    operation_lock_is_held,
)
from ..util import json_dumps


def _pkg() -> Any:
    return sys.modules["xenoid.cli"]


def print_json(data: Any) -> None:
    print(json_dumps(data))


def emit_result(
    data: Any,
    args: Optional[Any] = None,
    *,
    view: Optional[str] = None,
) -> None:
    if resolve_output_mode(args) == "json":
        _pkg().print_json(data)
        return
    _human_emit_result(data, args, view=view)


def runtime(args: argparse.Namespace) -> RuntimeManager:
    manager = _pkg().RuntimeManager(args.context, args.config, args.lease)
    manager.operation_lock_held = bool(getattr(args, "_operation_lock_held", False))
    return manager


def daemon(
    args: argparse.Namespace,
    manager: Optional[RuntimeManager] = None,
) -> DaemonClient:
    active_manager = manager or _pkg().runtime(args)
    return _pkg().DaemonClient(
        args.context,
        args.lease,
        active_manager.docker_base_cmd(),
    )


def command_env(args: argparse.Namespace) -> dict[str, str]:
    environment = {
        **_pkg().os.environ,
        "XENOID_PROJECT": str(args.project_root),
        "XENOID_INSTANCE": args.instance_name,
    }
    environment.pop("XENOID_OPERATION_LOCK_HELD", None)
    if getattr(args, "_operation_lock_held", False):
        environment[EXPECTED_INSTANCE_ID_ENV] = args.context.instance_id
    return environment


@contextmanager
def cli_operation_lock(args: argparse.Namespace) -> Iterator[None]:
    if operation_lock_is_held(args.context.instance_id):
        yield
        return
    timeout: Optional[float] = None
    raw_timeout = _pkg().os.environ.get(OPERATION_LOCK_TIMEOUT_ENV)
    if raw_timeout is not None:
        try:
            timeout = float(raw_timeout)
        except ValueError as exc:
            raise InstanceError(
                "instance_lock_timeout_invalid",
                "instance operation lock timeout is invalid",
            ) from exc
        if timeout < 0 or timeout > 300:
            raise InstanceError(
                "instance_lock_timeout_invalid",
                "instance operation lock timeout is invalid",
            )
    with instance_operation_lock(args.context.state_root, timeout_seconds=timeout):
        yield


def run_script(args: argparse.Namespace, name: str) -> dict[str, Any]:
    script = args.project_root / "scripts" / name
    proc = _pkg().run_bounded(
        [str(script)],
        cwd=args.project_root,
        env=_pkg().command_env(args),
        deadline=time.monotonic() + 900.0,
        project_root=args.project_root,
    )
    return {
        "ok": proc.ok,
        "state": proc.state,
        "errorCode": proc.error_code,
        "returncode": proc.returncode,
        "stdout": proc.stdout_tail,
        "stderr": proc.stderr_tail,
        "script": name,
    }


def _bootstrap_error(result: Any, fallback: str = "daemon_unreachable") -> str:
    if isinstance(result, dict):
        code = result.get("code")
        if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
            return code
        components = result.get("components")
        root = components.get("root") if isinstance(components, dict) else None
        root_error = root.get("errorCode") if isinstance(root, dict) else None
        if (
            isinstance(root_error, str)
            and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", root_error)
        ):
            return root_error
    return fallback


def _require_daemon_bootstrap(manager: RuntimeManager) -> None:
    reconciled = manager.reconcile_bootstrap()
    if (
        not isinstance(reconciled, dict)
        or reconciled.get("transportReady") is not True
        or reconciled.get("controlReady") is not True
    ):
        code = _pkg()._bootstrap_error(reconciled)
        raise InstanceError(code, code)


def bootstrap_client(args: argparse.Namespace) -> DaemonClient:
    manager = _pkg().runtime(args)
    _pkg()._require_daemon_bootstrap(manager)
    return _pkg().daemon(args, manager)


def transport_client(args: argparse.Namespace) -> DaemonClient:
    """Read-only daemon client: establish the read transport but never repair.

    Status reads are strictly observational. They set up the adb port forward
    and confirm public transport readiness, but never run the bootstrap
    sequence, so a read never restarts rootd, relaunches the Activity, or
    reconciles components. Recovery is an explicit `xenoid up`.
    """
    manager = _pkg().runtime(args)
    forwarded = manager.forward_daemon_port(timeout=5.0)
    if not isinstance(forwarded, dict) or forwarded.get("ok") is not True:
        raise InstanceError("daemon_unreachable", "daemon_unreachable")
    client = _pkg().daemon(args, manager)
    transport = client.transport(timeout=5.0)
    if not isinstance(transport, dict) or transport.get("transportReady") is not True:
        raise InstanceError("daemon_unreachable", "daemon_unreachable")
    return client


def _atomic_write_private_output(target: str, data: bytes, *, operation: str) -> Optional[str]:
    invalid = f"{operation}_target_invalid"
    failed = f"{operation}_failed"
    directory_fd: Optional[int] = None
    temporary_name: Optional[str] = None
    temporary_fd: Optional[int] = None
    try:
        expanded = _pkg().os.path.expanduser(_pkg().os.fspath(target))
        parent, name = _pkg().os.path.split(expanded)
        if not name or name in (".", ".."):
            return invalid
        directory_fd = _pkg().os.open(
            parent or ".",
            _pkg().os.O_RDONLY | getattr(_pkg().os, "O_CLOEXEC", 0) | getattr(_pkg().os, "O_DIRECTORY", 0),
        )
        try:
            before = _pkg().os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            before = None
        if before is not None and not stat.S_ISREG(before.st_mode):
            return invalid

        for _ in range(32):
            candidate = f".{name}.tmp-{secrets.token_hex(8)}"
            try:
                temporary_fd = _pkg().os.open(
                    candidate,
                    _pkg().os.O_WRONLY
                    | _pkg().os.O_CREAT
                    | _pkg().os.O_EXCL
                    | getattr(_pkg().os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=directory_fd,
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue
        if temporary_fd is None or temporary_name is None:
            return failed

        view = memoryview(data)
        while view:
            written = _pkg().os.write(temporary_fd, view)
            if written <= 0:
                return failed
            view = view[written:]
        _pkg().os.fchmod(temporary_fd, 0o600)
        _pkg().os.fsync(temporary_fd)
        _pkg().os.close(temporary_fd)
        temporary_fd = None

        try:
            current = _pkg().os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if before is None:
            if current is not None:
                return invalid
        elif (
            current is None
            or not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
        ):
            return invalid

        _pkg().os.replace(
            temporary_name,
            name,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
        )
        temporary_name = None
        try:
            _pkg().os.fsync(directory_fd)
        except OSError:
            pass
        return None
    except (OSError, TypeError, ValueError):
        return failed
    finally:
        if temporary_fd is not None:
            try:
                _pkg().os.close(temporary_fd)
            except OSError:
                pass
        if directory_fd is not None and temporary_name is not None:
            try:
                _pkg().os.unlink(temporary_name, dir_fd=directory_fd)
            except OSError:
                pass
        if directory_fd is not None:
            try:
                _pkg().os.close(directory_fd)
            except OSError:
                pass
