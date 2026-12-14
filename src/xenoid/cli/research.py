# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import json
import re
import shlex
import stat
import sys
import time
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Iterator,
    Mapping,
    Optional,
)

from ..backend import RuntimeManager
from ..config import list_instances, resolve_instance
from ..daemon_client import DaemonClient
from ..operation_lock import instance_operation_lock
from ..process import Redactor
from ..research import (
    APP_SCHEMA,
    CAPTURE_SCHEMA,
    FRIDA_SESSION_SCHEMA,
    INSPECTION_CLEANUP_SCHEMA,
    LOGCAT_SCHEMA,
    NETWORK_PROFILES,
    NETWORK_SHAPING_SCHEMA,
    PROTECTED_CONTROL_PACKAGE,
    ResearchController,
    ResearchError,
    SYSTEM_CA_SCHEMA,
    _LOGCAT_LEVELS,
    _LOGCAT_TAG_RE,
    _parse_logcat_line,
    validate_package_name,
)
from ..sensitive import scan_sensitive_bytes
from ..util import read_json_file
from ._common import _pkg


_MAX_LOGCAT_READ_LINES = 2000


_MAX_LOGCAT_FOLLOW_LINE_BYTES = 65536


_LOGCAT_LEVEL_RANK = {level: index for index, level in enumerate(_LOGCAT_LEVELS)}
_LOGCAT_LEVEL_RANK["A"] = len(_LOGCAT_LEVELS)


_NETWORK_PROFILE_CHOICES = tuple(NETWORK_PROFILES.keys()) + ("custom",)


_RESEARCH_PRIVATE_KEYS = frozenset({
    "accesskey",
    "apikey",
    "authorization",
    "command",
    "cookie",
    "credential",
    "credentials",
    "enginepath",
    "guestartifacts",
    "hostgeneratedfiles",
    "hostpath",
    "localpath",
    "password",
    "privatekey",
    "remotepath",
    "secret",
    "stagingpath",
    "token",
})


_RESEARCH_GUEST_PATH_KEYS = frozenset({"apkpaths", "codepath", "datadir", "targetdir"})


_RESEARCH_GUEST_PATH_PREFIXES = (
    "/system/",
    "/product/",
    "/system_ext/",
    "/vendor/",
    "/odm/",
    "/apex/",
    "/data/app/",
    "/data/user/",
    "/data/user_de/",
    "/data/misc/",
)


_RESEARCH_INLINE_SECRET_RE = re.compile(
    r"(?:X-Xenoid-Token\s*:\s*\S+|Bearer\s+\S+|xnd_[A-Za-z0-9_-]{8,}|"
    r"/var/run/xenoid(?:/[^\s\"']*)?|"
    r"/data/local/tmp/\.[A-Za-z0-9._-]+|"
    r"/data/system/\.core(?:/[^\s\"']*)?)",
    re.IGNORECASE,
)


_RESEARCH_HOST_PATH_RE = re.compile(
    r"(?:^|(?<=[\s\"'=:(]))(?:/(?:Users|home|private/tmp|private/var|tmp|var/folders)/[^\s\"')]+)"
)


def _redact_research_text(
    text: str,
    *,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
) -> str:
    known: list[str] = []
    if state_root is not None:
        known.append(str(state_root))
        try:
            known.append(str(state_root.resolve()))
        except OSError:
            pass
    redactor = Redactor(project_root=project_root, known_values=known)
    cleaned = redactor(text)
    cleaned = _RESEARCH_INLINE_SECRET_RE.sub("[REDACTED]", cleaned)
    cleaned = _RESEARCH_HOST_PATH_RE.sub("[REDACTED]", cleaned)
    if scan_sensitive_bytes(cleaned.encode("utf-8", errors="replace")):
        return "[REDACTED]"
    return cleaned


def _safe_guest_path(value: str, private_roots: tuple[str, ...]) -> Optional[str]:
    if (
        value.startswith(_RESEARCH_GUEST_PATH_PREFIXES)
        and ".." not in value.split("/")
        and not any(root and root in value for root in private_roots)
    ):
        return value
    return None


def _sanitize_research_result(
    value: Any,
    *,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
) -> Any:
    roots: list[str] = []
    for candidate in (project_root, state_root):
        if candidate is None:
            continue
        roots.append(str(candidate))
        try:
            roots.append(str(candidate.resolve()))
        except OSError:
            pass
    private_roots = tuple(r for r in dict.fromkeys(roots) if r)

    def clean(node: Any) -> Any:
        if isinstance(node, Mapping):
            sanitized: dict[str, Any] = {}
            for raw_key, item in node.items():
                key = str(raw_key)
                normalized = "".join(ch for ch in key.lower() if ch.isalnum())
                if (
                    normalized in _RESEARCH_PRIVATE_KEYS
                    or normalized.endswith("password")
                    or normalized.endswith("secret")
                    or normalized.endswith("token")
                ):
                    continue
                if normalized in _RESEARCH_GUEST_PATH_KEYS:
                    if isinstance(item, str):
                        safe = _pkg()._safe_guest_path(item, private_roots)
                        if safe is not None:
                            sanitized[key] = safe
                        elif item == "":
                            sanitized[key] = ""
                    elif isinstance(item, list):
                        sanitized[key] = [
                            safe
                            for entry in item
                            if isinstance(entry, str)
                            and (safe := _pkg()._safe_guest_path(entry, private_roots)) is not None
                        ]
                    continue
                if normalized.endswith("path"):
                    continue
                if key == "packages" and isinstance(item, list):
                    filtered = [
                        clean(entry)
                        for entry in item
                        if not (
                            isinstance(entry, Mapping)
                            and entry.get("package") == PROTECTED_CONTROL_PACKAGE
                        )
                    ]
                    sanitized[key] = filtered
                    continue
                sanitized[key] = clean(item)
            return sanitized
        if isinstance(node, (list, tuple)):
            return [clean(item) for item in node]
        if isinstance(node, str):
            return _pkg()._redact_research_text(
                node,
                project_root=project_root,
                state_root=state_root,
            )
        return node

    return clean(value)


def _research(
    args: argparse.Namespace,
    *,
    mutate: bool = True,
    manager: Optional[RuntimeManager] = None,
) -> ResearchController:
    mgr = manager or _pkg().runtime(args)
    client: Optional[DaemonClient] = None

    def daemon_factory(timeout: float = 15.0) -> DaemonClient:
        nonlocal client
        if client is None:
            client = _pkg().bootstrap_client(args) if mutate else _pkg().transport_client(args)
        if type(client) is _pkg().DaemonClient and timeout > client.timeout:
            client.timeout = float(timeout)
        return client

    return _pkg().ResearchController(mgr, daemon_factory=daemon_factory)


def _emit_research_result(
    args: argparse.Namespace,
    result: Mapping[str, Any],
    *,
    view: Optional[str] = None,
) -> int:
    context = getattr(args, "context", None)
    sanitized = _pkg()._sanitize_research_result(
        result,
        project_root=getattr(context, "project_root", None),
        state_root=getattr(context, "state_root", None),
    )
    _pkg().emit_result(sanitized, args, view=view)
    return 0 if isinstance(sanitized, Mapping) and sanitized.get("ok") is True else 1


def _check_not_protected_app_target(target: str) -> Optional[dict[str, Any]]:
    pkg = target.split("/", 1)[0] if "/" in target else target
    if pkg == PROTECTED_CONTROL_PACKAGE:
        return ResearchError(
            "protected_package",
            "control-plane daemon package cannot be accessed through public app commands",
            schema=APP_SCHEMA,
        ).as_dict()
    return None


def _inspect_status(controller: Any) -> dict[str, Any]:
    frida_stat = controller.frida_session_status()
    if not isinstance(frida_stat, Mapping) or frida_stat.get("ok") is not True:
        if isinstance(frida_stat, Mapping):
            return dict(frida_stat)
        return ResearchError(
            "inspection_status_unavailable",
            "unable to query inspection status",
            schema="dev.xenoid.inspection-status/v1",
        ).as_dict()
    ca_stat = controller.ca_list()
    if not isinstance(ca_stat, Mapping) or ca_stat.get("ok") is not True:
        if isinstance(ca_stat, Mapping):
            return dict(ca_stat)
        return ResearchError(
            "ca_status_unavailable",
            "unable to query CA overlay status",
            schema=SYSTEM_CA_SCHEMA,
        ).as_dict()
    inspection = frida_stat.get("inspection")
    insp_ok = isinstance(inspection, Mapping) and inspection.get("ok") is True
    processes_active = bool(insp_ok and inspection.get("processesActive") is True)
    artifacts_present = bool(insp_ok and inspection.get("artifactsPresent") is True)
    ca_overlay_present = bool(
        (insp_ok and inspection.get("caOverlayPresent") is True)
        or ca_stat.get("overlayMounted") is True
    )
    session = frida_stat.get("session")
    restart_required = bool(
        (insp_ok and inspection.get("restartRequired") is True)
        or ca_stat.get("restartRequired") is True
        or (isinstance(session, Mapping) and session.get("cleanupRequired") is True)
    )
    inspection_clean = bool(
        insp_ok
        and inspection.get("inspectionClean") is True
        and not (processes_active or artifacts_present or ca_overlay_present or restart_required)
    )
    payload: dict[str, Any] = {
        "ok": insp_ok,
        "schema": "dev.xenoid.inspection-status/v1",
        "inspectionClean": inspection_clean,
        "processesActive": processes_active,
        "artifactsPresent": artifacts_present,
        "caOverlayPresent": ca_overlay_present,
        "restartRequired": restart_required,
        "active": not inspection_clean,
        "frida": {
            "active": bool(frida_stat.get("active")),
            "liveFridaRunning": bool(frida_stat.get("liveFridaRunning")),
            "session": session,
        },
        "ca": {
            "overlayMounted": bool(ca_stat.get("overlayMounted")),
            "targetDir": ca_stat.get("targetDir") or "",
            "installedCerts": list(ca_stat.get("installedCerts") or []),
            "stockCertCount": int(ca_stat.get("stockCertCount") or 0),
            "restartRequired": bool(ca_stat.get("restartRequired")),
        },
        "inspection": dict(inspection) if isinstance(inspection, Mapping) else {"ok": False},
    }
    if not insp_ok:
        err = str(
            (inspection.get("error") if isinstance(inspection, Mapping) else "")
            or "inspection_status_unavailable"
        )
        payload["error"] = err
        payload["errorCode"] = err
    return payload


def _inspect_cleanup(controller: Any) -> dict[str, Any]:
    cleaned = controller.cleanup_all_research_state(restart_runtime=True)
    if not isinstance(cleaned, Mapping):
        return ResearchError(
            "research_cleanup_incomplete",
            "inspection cleanup returned an invalid response",
            schema=INSPECTION_CLEANUP_SCHEMA,
            detail={"inspectionClean": False},
        ).as_dict()
    result = dict(cleaned)
    if result.get("ok") is not True:
        result.setdefault("inspectionClean", False)
        return result
    reconciled = controller.reconcile_inspection_host(verify_guest_clean=True)
    if not isinstance(reconciled, Mapping) or reconciled.get("ok") is not True:
        err = (
            str(reconciled.get("errorCode") or reconciled.get("error") or "inspection_cleanup_incomplete")
            if isinstance(reconciled, Mapping)
            else "inspection_cleanup_incomplete"
        )
        return {
            "ok": False,
            "schema": INSPECTION_CLEANUP_SCHEMA,
            "inspectionClean": False,
            "error": err,
            "errorCode": err,
            "steps": result.get("steps", {}),
            "hostReconciled": dict(reconciled) if isinstance(reconciled, Mapping) else {"ok": False},
        }
    steps = result.get("steps") if isinstance(result.get("steps"), Mapping) else {}
    frida_step = steps.get("fridaAndRestart") if isinstance(steps.get("fridaAndRestart"), Mapping) else {}
    if "inspectionClean" in frida_step:
        inspection_clean = bool(frida_step.get("inspectionClean") is True)
    elif "inspectionClean" in result:
        inspection_clean = bool(result.get("inspectionClean") is True)
    else:
        status = _pkg()._inspect_status(controller)
        inspection_clean = bool(status.get("ok") is True and status.get("inspectionClean") is True)
    if not inspection_clean:
        return {
            "ok": False,
            "schema": INSPECTION_CLEANUP_SCHEMA,
            "inspectionClean": False,
            "error": "inspection_not_clean_after_cleanup",
            "errorCode": "inspection_not_clean_after_cleanup",
            "steps": result.get("steps", {}),
            "hostReconciled": dict(reconciled),
        }
    result["inspectionClean"] = True
    result["hostReconciled"] = dict(reconciled)
    return result


def _frida_stop_with_research(
    controller: ResearchController,
    *,
    restart: bool = False,
) -> dict[str, Any]:
    if restart:
        return controller.frida_session_cleanup_and_restart()
    session_path = controller.research_state_dir / "frida-session.json"
    record: Optional[dict[str, Any]] = None
    if _pkg().os.path.lexists(session_path):
        try:
            info = _pkg().os.lstat(session_path)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != _pkg().os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                return ResearchError(
                    "state_file_mode_invalid",
                    "frida session state file permissions are invalid",
                    schema=FRIDA_SESSION_SCHEMA,
                ).as_dict()
            loaded = read_json_file(session_path)
            if isinstance(loaded, dict):
                record = loaded
        except (OSError, ValueError):
            return ResearchError(
                "state_corrupt",
                "frida session state file is unreadable",
                schema=FRIDA_SESSION_SCHEMA,
            ).as_dict()
    removed_port: Optional[int] = None
    if record is not None:
        fwd_port = record.get("hostForwardPort")
        lease = controller.lease
        reserved = {lease.host_adb_port, lease.host_daemon_port}
        if isinstance(fwd_port, int) and not isinstance(fwd_port, bool) and fwd_port not in reserved:
            controller.runtime.adb(["forward", "--remove", f"tcp:{fwd_port}"], timeout=10.0)
            removed_port = fwd_port
    stopped = controller._daemon(timeout=30.0).frida_stop()
    if not isinstance(stopped, Mapping):
        return ResearchError(
            "frida_stop_failed",
            "daemon failed to stop frida",
            schema=FRIDA_SESSION_SCHEMA,
        ).as_dict()
    result = dict(stopped)
    if result.get("ok") is True and record is not None:
        updated = dict(record)
        updated["state"] = "stopped"
        updated["hostForwardPort"] = None
        updated["stoppedAt"] = int(time.time())
        updated["cleanupRequired"] = True
        encoded = (json.dumps(updated, indent=2, sort_keys=True) + "\n").encode("utf-8")
        write_error = _pkg()._atomic_write_private_output(
            str(session_path),
            encoded,
            operation="frida_session",
        )
        if write_error is not None:
            return ResearchError(
                write_error,
                "failed to persist stopped frida session state",
                schema=FRIDA_SESSION_SCHEMA,
            ).as_dict()
    if removed_port is not None:
        result["removedForwardPort"] = removed_port
    if record is not None:
        result["restartRequired"] = True
    return result


def cmd_root_status(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).root_status()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_root_exec(args: argparse.Namespace) -> int:
    result = _pkg().bootstrap_client(args).root_exec(" ".join(args.command))
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_frida_install(args: argparse.Namespace) -> int:
    from_file = getattr(args, "from_file", None)
    if from_file:
        result = _pkg().runtime(args).deploy_frida(from_file, args.remote_path)
    else:
        result = _pkg().runtime(args).install_frida(
            version=args.version,
            arch=args.arch,
            out_dir=args.out_dir,
            remote_path=args.remote_path,
        )
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


def cmd_frida_load_script(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).load_frida_script(args.package, args.script, spawn=args.spawn, oneshot=args.oneshot)
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


def cmd_frida_start(args: argparse.Namespace) -> int:
    random_port = bool(getattr(args, "random_port", False))
    if args.port is not None and random_port:
        return _pkg()._emit_research_result(
            args,
            ResearchError(
                "frida_port_conflict",
                "specify either --port or --random-port, not both",
                schema=FRIDA_SESSION_SCHEMA,
            ).as_dict(),
        )
    result = _pkg()._research(args, mutate=True).frida_session_start(
        opt_in=True,
        port=args.port,
        random_port=random_port,
        host_forward=bool(getattr(args, "host_forward", True)),
    )
    return _pkg()._emit_research_result(args, result)


def cmd_frida_stop(args: argparse.Namespace) -> int:
    result = _pkg()._frida_stop_with_research(
        _pkg()._research(args, mutate=True),
        restart=bool(getattr(args, "restart", False)),
    )
    return _pkg()._emit_research_result(args, result)


def cmd_frida_status(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).frida_status()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def _iter_bounded_binary_lines(
    stream: BinaryIO,
    *,
    max_bytes: int = _MAX_LOGCAT_FOLLOW_LINE_BYTES,
) -> Iterator[str]:
    while True:
        chunk = stream.readline(max_bytes)
        if not chunk:
            break
        if not chunk.endswith(b"\n"):
            # Discard oversized line remainder without buffering in memory.
            while True:
                tail = stream.readline(max_bytes)
                if not tail or tail.endswith(b"\n"):
                    break
        yield chunk.decode("utf-8", errors="replace").rstrip("\r\n")


def _stream_logcat_follow(
    controller: Any,
    *,
    package: Optional[str],
    tag: Optional[str],
    level: str,
    lines: int,
    as_json: bool,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
    output: Optional[Any] = None,
) -> int:
    out = sys.stdout if output is None else output
    try:
        if type(lines) is not int or not 1 <= lines <= _pkg()._MAX_LOGCAT_READ_LINES:
            raise ResearchError(
                "logcat_bounds_invalid",
                f"lines must be between 1 and {_pkg()._MAX_LOGCAT_READ_LINES}",
                schema=LOGCAT_SCHEMA,
            )
        if not isinstance(level, str) or level not in _LOGCAT_LEVELS:
            raise ResearchError(
                "logcat_level_invalid",
                "level must be one of V, D, I, W, E, F",
                schema=LOGCAT_SCHEMA,
            )
        if tag is not None and (not isinstance(tag, str) or _LOGCAT_TAG_RE.fullmatch(tag) is None):
            raise ResearchError("logcat_tag_invalid", "invalid logcat tag filter", schema=LOGCAT_SCHEMA)
        pkg = validate_package_name(package, schema=LOGCAT_SCHEMA) if package is not None else None
    except ResearchError as exc:
        _pkg().print_json(_pkg()._sanitize_research_result(exc.as_dict(), project_root=project_root, state_root=state_root))
        return 1

    min_rank = _LOGCAT_LEVEL_RANK[level]

    def emit_line(raw_line: str, pid_filter: Optional[set[int]]) -> bool:
        if not raw_line or raw_line.startswith("--------- beginning of "):
            return False
        parsed = _parse_logcat_line(raw_line)
        if pid_filter is not None:
            line_pid = parsed.get("pid")
            if not isinstance(line_pid, int) or line_pid not in pid_filter:
                return False
        if tag is not None and parsed.get("tag") != tag:
            return False
        if level != "V" and _LOGCAT_LEVEL_RANK.get(str(parsed.get("level", "")), -1) < min_rank:
            return False
        clean_line = _pkg()._redact_research_text(
            raw_line,
            project_root=project_root,
            state_root=state_root,
        )
        if as_json:
            entry = _parse_logcat_line(clean_line)
            out.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        else:
            out.write(clean_line + "\n")
        out.flush()
        return True

    follow_fn = getattr(controller, "logcat_follow", None)
    if callable(follow_fn):
        try:
            for raw_line in follow_fn(package=pkg, tag=tag, min_level=level, lines=lines):
                if isinstance(raw_line, str):
                    emit_line(raw_line, None)
            return 0
        except (KeyboardInterrupt, BrokenPipeError):
            return 0
        except ResearchError as exc:
            _pkg().print_json(_pkg()._sanitize_research_result(exc.as_dict(), project_root=project_root, state_root=state_root))
            return 1

    pids: list[int] = []
    if pkg is not None:
        pid_res = controller._daemon(timeout=10.0).root_exec(f"pidof {shlex.quote(pkg)} || true")
        if not isinstance(pid_res, Mapping) or pid_res.get("ok") is not True:
            _pkg().print_json(
                ResearchError(
                    "logcat_pid_resolution_failed",
                    "failed to resolve package PID",
                    schema=LOGCAT_SCHEMA,
                ).as_dict()
            )
            return 1
        pids = [int(tok) for tok in str(pid_res.get("stdout", "")).split() if tok.isdigit()]
        if not pids:
            _pkg().print_json(
                ResearchError(
                    "package_not_running",
                    f"package {pkg} is not running",
                    schema=LOGCAT_SCHEMA,
                    detail={"package": pkg},
                ).as_dict()
            )
            return 1

    envelope = controller.runtime.observe_runtime_envelope()
    if (
        not isinstance(envelope, Mapping)
        or envelope.get("state") != "running"
        or envelope.get("ownershipValid") is False
    ):
        _pkg().print_json(
            ResearchError(
                "runtime_not_running",
                "owned Android runtime is not running",
                schema=LOGCAT_SCHEMA,
            ).as_dict()
        )
        return 1

    adb_bin = _pkg().which("adb")
    if adb_bin is None:
        _pkg().print_json(
            ResearchError(
                "adb_not_found",
                "adb executable not found",
                schema=LOGCAT_SCHEMA,
            ).as_dict()
        )
        return 1

    cmd = [
        adb_bin,
        "-s",
        str(controller.runtime.adb_target),
        "logcat",
        "-v",
        "threadtime",
        "-T",
        str(lines),
        "-b",
        "main",
        "-b",
        "system",
        "-b",
        "crash",
    ]
    if len(pids) == 1:
        cmd.append(f"--pid={pids[0]}")
    if tag is not None:
        cmd.extend(["-s", f"{tag}:{level}"])
    elif level != "V":
        cmd.append(f"*:{level}")

    pid_filter = set(pids) if pids else None
    emitted = 0
    proc = _pkg().subprocess.Popen(
        cmd,
        stdout=_pkg().subprocess.PIPE,
        stderr=_pkg().subprocess.PIPE,
        text=False,
        bufsize=0,
    )
    try:
        if proc.stdout is not None:
            for raw_line in _pkg()._iter_bounded_binary_lines(proc.stdout):
                if emit_line(raw_line, pid_filter):
                    emitted += 1
        returncode = proc.wait()
        if returncode != 0 and emitted == 0:
            _pkg().print_json(
                ResearchError(
                    "logcat_follow_failed",
                    "adb logcat stream exited with an error",
                    schema=LOGCAT_SCHEMA,
                ).as_dict()
            )
            return 1
        return 0
    except (KeyboardInterrupt, BrokenPipeError):
        return 0
    finally:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def cmd_logcat(args: argparse.Namespace) -> int:
    if type(args.lines) is not int or not 1 <= args.lines <= _pkg()._MAX_LOGCAT_READ_LINES:
        return _pkg()._emit_research_result(
            args,
            ResearchError(
                "logcat_bounds_invalid",
                f"lines must be between 1 and {_pkg()._MAX_LOGCAT_READ_LINES}",
                schema=LOGCAT_SCHEMA,
            ).as_dict(),
        )
    if args.follow:
        context = getattr(args, "context", None)
        return _pkg()._stream_logcat_follow(
            _pkg()._research(args, mutate=False),
            package=args.package,
            tag=args.tag,
            level=args.level,
            lines=args.lines,
            as_json=bool(args.json),
            project_root=getattr(context, "project_root", None),
            state_root=getattr(context, "state_root", None),
        )
    result = _pkg()._research(args, mutate=False).logcat_read(
        package=args.package,
        tag=args.tag,
        min_level=args.level,
        lines=args.lines,
    )
    return _pkg()._emit_research_result(args, result)


def cmd_port(args: argparse.Namespace) -> int:
    action = args.port_action
    if action == "list":
        return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=False).port_forward_list())
    controller = _pkg()._research(args, mutate=True)
    if action == "forward":
        remote: Any = int(args.remote) if isinstance(args.remote, str) and args.remote.isdigit() else args.remote
        return _pkg()._emit_research_result(
            args,
            controller.port_rule_add("forward", args.local_port, remote, rebind=bool(args.rebind)),
        )
    if action == "reverse":
        host: Any = int(args.host_port) if isinstance(args.host_port, str) and args.host_port.isdigit() else args.host_port
        return _pkg()._emit_research_result(
            args,
            controller.port_rule_add("reverse", args.guest_port, host, rebind=bool(args.rebind)),
        )
    if action == "remove":
        return _pkg()._emit_research_result(args, controller.port_rule_remove(args.direction, args.port))
    if action == "clear":
        if getattr(args, "reverse_only", False):
            return _pkg()._emit_research_result(args, controller.port_reverse_clear())
        return _pkg()._emit_research_result(
            args,
            controller.port_forward_clear(include_reverse=not bool(getattr(args, "forwards_only", False))),
        )
    return _pkg()._emit_research_result(args, controller.port_forward_reconcile())


def cmd_gc(args: argparse.Namespace) -> int:
    from ..gc import run_gc

    result = run_gc(
        args.project_root,
        dry_run=bool(args.dry_run),
        keep_images=max(0, int(args.keep_images)),
        include_fstrim=bool(args.include_fstrim),
        instance_name=getattr(args, "instance_name", None),
    )
    if bool(getattr(args, "prune_backups", False)) and not bool(args.dry_run):
        pruned: dict[str, Any] = {}
        for row in list_instances(project_root=args.project_root):
            name = str(row.get("instanceName") or "")
            if not name:
                continue
            try:
                ctx, cfg, lease = resolve_instance(name, project_root=args.project_root)
                with instance_operation_lock(ctx.state_root):
                    mgr = _pkg().RuntimeManager(ctx, cfg, lease)
                    mgr.operation_lock_held = True
                    pruned[name] = _pkg().SnapshotStore(mgr).prune_backups()
            except Exception as exc:
                pruned[name] = {"ok": False, "error": getattr(exc, "code", "prune_backups_failed")}
        result["prunedBackups"] = pruned
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") is True else 1


def cmd_jdwp(args: argparse.Namespace) -> int:
    action = args.jdwp_action
    if action == "list":
        return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=False).jdwp_list())
    controller = _pkg()._research(args, mutate=True)
    if action in {"set", "set-debug-app"}:
        return _pkg()._emit_research_result(
            args,
            controller.jdwp_set_debug_app(
                args.package,
                wait=not bool(args.no_wait),
                persistent=bool(args.persistent),
            ),
        )
    if action in {"clear", "clear-debug-app"}:
        return _pkg()._emit_research_result(args, controller.jdwp_clear_debug_app())
    if action == "attach":
        target: Any = int(args.target) if isinstance(args.target, str) and args.target.isdigit() else args.target
        return _pkg()._emit_research_result(
            args,
            controller.jdwp_attach(
                target,
                local_port=args.local_port,
                wait_for_debugger=bool(args.wait),
            ),
        )
    return _pkg()._emit_research_result(
        args,
        controller.jdwp_detach(
            session_id=args.session_id,
            local_port=args.local_port,
            clear_debug_app=not bool(args.keep_debug_app),
        ),
    )


def cmd_network(args: argparse.Namespace) -> int:
    action = args.network_action
    if action == "status":
        return _pkg()._emit_research_result(
            args,
            _pkg()._research(args, mutate=False).network_shape_status(interface=args.interface),
        )
    controller = _pkg()._research(args, mutate=True)
    if action == "clear":
        return _pkg()._emit_research_result(args, controller.network_shape_clear(interface=args.interface))
    if action == "reconcile":
        return _pkg()._emit_research_result(args, controller.network_shape_reconcile())
    has_custom_override = any(
        value is not None
        for value in (
            args.delay_ms,
            args.jitter_ms,
            args.loss_pct,
            args.rate_kbps,
            args.burst_bytes,
            args.tbf_latency_ms,
        )
    ) or bool(args.offline)
    if args.profile != "custom" and has_custom_override:
        return _pkg()._emit_research_result(
            args,
            ResearchError(
                "network_profile_custom_flags_only",
                "custom shaping parameters may only be passed with profile 'custom'",
                schema=NETWORK_SHAPING_SCHEMA,
            ).as_dict(),
        )
    return _pkg()._emit_research_result(
        args,
        controller.network_shape_apply(
            args.profile,
            interface=args.interface,
            delay_ms=0 if args.delay_ms is None else args.delay_ms,
            jitter_ms=0 if args.jitter_ms is None else args.jitter_ms,
            loss_pct=0.0 if args.loss_pct is None else args.loss_pct,
            rate_kbps=0 if args.rate_kbps is None else args.rate_kbps,
            burst_bytes=0 if args.burst_bytes is None else args.burst_bytes,
            tbf_latency_ms=400 if args.tbf_latency_ms is None else args.tbf_latency_ms,
            offline=bool(args.offline),
        ),
    )


def cmd_capture(args: argparse.Namespace) -> int:
    action = args.capture_action
    if action == "status":
        return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=False).capture_status())
    controller = _pkg()._research(args, mutate=True)
    if action == "start":
        if args.bpf is not None and args.filter is not None and args.bpf != args.filter:
            return _pkg()._emit_research_result(
                args,
                ResearchError(
                    "capture_bpf_conflict",
                    "conflicting --bpf and --filter values",
                    schema=CAPTURE_SCHEMA,
                ).as_dict(),
            )
        bpf = args.bpf if args.bpf is not None else (args.filter or "")
        return _pkg()._emit_research_result(
            args,
            controller.capture_start(
                interface=args.interface,
                duration_sec=args.duration_sec,
                max_mb=args.max_mb,
                bpf=bpf,
            ),
        )
    if action == "purge":
        return _pkg()._emit_research_result(args, controller.capture_purge(capture_id=args.capture_id))
    out_path = args.out
    if out_path is not None:
        expanded = _pkg().os.path.expanduser(_pkg().os.fspath(out_path))
        if _pkg().os.path.lexists(expanded):
            try:
                mode = _pkg().os.lstat(expanded).st_mode
            except OSError:
                mode = 0
            if not stat.S_ISREG(mode):
                return _pkg()._emit_research_result(
                    args,
                    ResearchError(
                        "capture_output_unsafe",
                        "refusing to write capture to non-regular output path",
                        schema=CAPTURE_SCHEMA,
                    ).as_dict(),
                )
        return _pkg()._emit_research_result(
            args,
            controller.capture_stop(
                capture_id=args.capture_id,
                out_path=out_path,
                purge_engine=not bool(args.keep_engine),
            ),
        )
    return _pkg()._emit_research_result(
        args,
        controller.capture_stop(
            capture_id=args.capture_id,
            out_path=None,
            purge_engine=bool(args.purge),
        ),
    )


def cmd_inspect(args: argparse.Namespace) -> int:
    action = args.inspect_action
    if action == "status":
        return _pkg()._emit_research_result(args, _pkg()._inspect_status(_pkg()._research(args, mutate=False)))
    if action == "ca-list":
        return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=False).ca_list())
    controller = _pkg()._research(args, mutate=True)
    if action == "ca-install":
        return _pkg()._emit_research_result(
            args,
            controller.ca_install(args.cert, propagate_namespaces=not bool(args.no_propagate)),
        )
    if action == "ca-clear":
        if args.cert:
            return _pkg()._emit_research_result(args, controller.ca_remove(args.cert, rollback_if_empty=True))
        return _pkg()._emit_research_result(
            args,
            controller.ca_rollback(restart_runtime=bool(args.restart)),
        )
    return _pkg()._emit_research_result(args, _pkg()._inspect_cleanup(controller))
