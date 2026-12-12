from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import getpass
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import time
import webbrowser
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Mapping, Optional
from urllib.parse import urlsplit

from . import __version__
from .backend import RuntimeManager
from .convergence import ConvergenceExecutor, ConvergencePlan
from .artifacts import ALL_TARGETS, TARGETS, ArtifactBuilder, ArtifactError
from .cellular import CellularError, encode_profile_v1
from .config import (
    InstanceError,
    RUNTIME_RESOURCE_FIELDS,
    delete_instance_record,
    initialize_instance,
    instance_config_path,
    list_instances,
    merge_config,
    resolve_instance,
    resolve_project_root,
    rotate_instance_network,
    save_config,
    select_instance_name,
)
from .daemon_client import (
    KEYBOX_MAX_SOURCE_BYTES,
    PROXY_MAX_SOURCE_BYTES,
    DaemonClient,
    _keybox_public_response,
)
from .doctor import build_doctor_report
from .fleet import DEFAULT_CONCURRENCY, MAX_INLINE_SCRIPT_BYTES, FleetError, FleetOrchestrator
from .ota import DEFAULT_MIN_RUNTIME_SCHEMA, DEFAULT_OTA_CHANNEL
from .instrumentation import (
    INSTRUMENTATION_SCHEMA,
    InstrumentationError,
    InstrumentationRunner,
)
from .device_identity import (
    REGENERATION_PHASES,
    GOOGLE_IDENTITY_MODE_OFFLINE,
    GOOGLE_IDENTITY_MODE_ONLINE,
    GOOGLE_IDENTITY_MODES,
    DeviceIdentityStore,
    IdentityError,
    RegenerationJournal,
    converge_instance_identity,
    generate_boot_id,
    generate_stable_target,
    identity_field_key,
    materialize_profile,
    public_identity_state,
    stable_identity_digest,
    stage_instance_profile_apply,
    validate_instance_profile,
    validate_identity_value,
)
from .google_services import (
    AVAILABILITY_PRODUCTION,
    MICROG_PLAY_RELEASE,
    PROVIDER_NONE,
    PROVIDER_MICROG,
    GoogleBindingStore,
    GoogleServicesError,
    binding_matches,
    import_microg,
    ensure_google_services_assets,
    import_mindthegapps,
    load_release_spec,
    quick_validate_assets,
    registered_releases,
    registry_public,
    resolve_google_runtime_spec,
)
from .process import Redactor, run_bounded
from .location import (
    DEFAULT_COUNTRY,
    LocationError,
    LocationStateStore,
    STAGE_SCHEMA,
    convergence_action,
    location_runtime_epoch,
    masked_android_status,
    normalize_country,
    public_summary,
    supported_countries,
)
from .operation_lock import (
    EXPECTED_INSTANCE_ID_ENV,
    OPERATION_LOCK_TIMEOUT_ENV,
    instance_operation_lock,
    operation_lock_is_held,
)
from .proxy_controller import ProxyController
from .research import (
    APP_SCHEMA,
    CAPTURE_SCHEMA,
    FRIDA_SESSION_SCHEMA,
    INSPECTION_CLEANUP_SCHEMA,
    JDWP_SCHEMA,
    LOGCAT_SCHEMA,
    MAX_CAPTURE_DURATION_SECONDS,
    MAX_CAPTURE_MB,
    NETWORK_PROFILES,
    NETWORK_SHAPING_SCHEMA,
    PORT_FORWARD_SCHEMA,
    PROTECTED_CONTROL_PACKAGE,
    SYSTEM_CA_SCHEMA,
    ResearchController,
    ResearchError,
    _LOGCAT_LEVELS,
    _LOGCAT_TAG_RE,
    _parse_logcat_line,
    validate_package_name,
)
from .sensitive import scan_sensitive_bytes
from .snapshots import SnapshotStore
from .storage import (
    StorageError,
    StorageStateStore,
)
from .util import (
    bounded_timeout,
    command_timeout,
    json_dumps,
    read_json_file,
    validate_release_version,
    write_json_file,
    which,
)



_KEYBOX_CHUNK_BYTES = 1024 * 1024
_KEYBOX_PRIVATE_MODES = frozenset({0o400, 0o600})


class _KeyboxFileError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _same_keybox_file(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev == right.st_dev
        and left.st_ino == right.st_ino
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
    )


def _private_keybox_file(state: os.stat_result) -> bool:
    return (
        stat.S_ISREG(state.st_mode)
        and state.st_uid == os.getuid()
        and stat.S_IMODE(state.st_mode) in _KEYBOX_PRIVATE_MODES
        and 0 < state.st_size <= KEYBOX_MAX_SOURCE_BYTES
    )


@contextmanager
def _validated_keybox_source(
    path: str,
) -> Iterator[tuple[BinaryIO, int, str, os.stat_result]]:
    try:
        source = Path(path).expanduser()
        before = os.lstat(source)
    except (OSError, RuntimeError, ValueError) as exc:
        raise _KeyboxFileError("keybox_file_invalid") from exc
    if not _private_keybox_file(before):
        raise _KeyboxFileError("keybox_file_invalid")

    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise _KeyboxFileError("keybox_file_invalid")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(source, flags)
    except (OSError, ValueError) as exc:
        raise _KeyboxFileError("keybox_file_invalid") from exc

    try:
        stream = os.fdopen(descriptor, "rb", closefd=True)
    except (OSError, ValueError) as exc:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise _KeyboxFileError("keybox_file_invalid") from exc
    try:
        try:
            opened = os.fstat(descriptor)
            linked = os.lstat(source)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        if (
            not _private_keybox_file(opened)
            or not _same_keybox_file(before, opened)
            or not _same_keybox_file(opened, linked)
        ):
            raise _KeyboxFileError("keybox_file_changed")

        digest = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = stream.read(_KEYBOX_CHUNK_BYTES)
            except OSError as exc:
                raise _KeyboxFileError("keybox_file_changed") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > KEYBOX_MAX_SOURCE_BYTES:
                raise _KeyboxFileError("keybox_file_changed")
            digest.update(chunk)

        try:
            after = os.fstat(descriptor)
            linked_after = os.lstat(source)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        if (
            total != before.st_size
            or not _private_keybox_file(after)
            or not _same_keybox_file(opened, after)
            or not _same_keybox_file(after, linked_after)
        ):
            raise _KeyboxFileError("keybox_file_changed")
        try:
            stream.seek(0)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        yield stream, total, digest.hexdigest(), after
    finally:
        try:
            stream.close()
        except OSError:
            pass


def print_json(data: Any) -> None:
    print(json_dumps(data))


def runtime(args: argparse.Namespace) -> RuntimeManager:
    manager = RuntimeManager(args.context, args.config, args.lease)
    manager.operation_lock_held = bool(getattr(args, "_operation_lock_held", False))
    return manager


def daemon(
    args: argparse.Namespace,
    manager: Optional[RuntimeManager] = None,
) -> DaemonClient:
    active_manager = manager or runtime(args)
    return DaemonClient(
        args.context,
        args.lease,
        active_manager.docker_base_cmd(),
    )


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
                        safe = _safe_guest_path(item, private_roots)
                        if safe is not None:
                            sanitized[key] = safe
                        elif item == "":
                            sanitized[key] = ""
                    elif isinstance(item, list):
                        sanitized[key] = [
                            safe
                            for entry in item
                            if isinstance(entry, str)
                            and (safe := _safe_guest_path(entry, private_roots)) is not None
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
            return _redact_research_text(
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
    mgr = manager or runtime(args)
    client: Optional[DaemonClient] = None

    def daemon_factory(timeout: float = 15.0) -> DaemonClient:
        nonlocal client
        if client is None:
            client = bootstrap_client(args) if mutate else transport_client(args)
        if type(client) is DaemonClient and timeout > client.timeout:
            client.timeout = float(timeout)
        return client

    return ResearchController(mgr, daemon_factory=daemon_factory)


def _emit_research_result(args: argparse.Namespace, result: Mapping[str, Any]) -> int:
    context = getattr(args, "context", None)
    sanitized = _sanitize_research_result(
        result,
        project_root=getattr(context, "project_root", None),
        state_root=getattr(context, "state_root", None),
    )
    print_json(sanitized)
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
        status = _inspect_status(controller)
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
    if os.path.lexists(session_path):
        try:
            info = os.lstat(session_path)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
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
        write_error = _atomic_write_private_output(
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


def command_env(args: argparse.Namespace) -> dict[str, str]:
    environment = {
        **os.environ,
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
    raw_timeout = os.environ.get(OPERATION_LOCK_TIMEOUT_ENV)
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
    proc = run_bounded(
        [str(script)],
        cwd=args.project_root,
        env=command_env(args),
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


def cmd_install_runtime(args: argparse.Namespace) -> int:
    script = args.project_root / "scripts" / "install-macos-runtime.sh"
    cmd = [str(script)] + (["--dry-run"] if args.dry_run else [])
    proc = run_bounded(
        cmd,
        cwd=args.project_root,
        env=command_env(args),
        deadline=time.monotonic() + 3600.0,
        project_root=args.project_root,
    )
    result = {"ok": proc.ok, "state": proc.state, "errorCode": proc.error_code, "returncode": proc.returncode, "stdout": proc.stdout_tail, "stderr": proc.stderr_tail, "script": script.name}
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    report = build_doctor_report(
        args.context,
        args.config,
        args.lease,
        full=args.full,
        require_runtime=args.require_runtime,
    )
    if args.out:
        write_json_file(Path(args.out), report)
    print_json(report)
    return 0 if report["ok"] else 1

_CONSOLE_BIND = "127.0.0.1"
_CONSOLE_PORT = 8765


_UP_TIMEOUT_SECONDS = 7200.0


def _write_up_progress(event: Mapping[str, Any]) -> None:
    sys.stderr.write(
        json.dumps(
            dict(event),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stderr.flush()


def _execute_convergence(
    args: argparse.Namespace,
    *,
    manager: Optional[RuntimeManager] = None,
    regeneration_capability: Any = None,
) -> dict[str, Any]:
    executor = ConvergenceExecutor(manager or runtime(args))
    with command_timeout(_UP_TIMEOUT_SECONDS):
        return executor.run(
            progress=_write_up_progress,
            skip_build=bool(getattr(args, "skip_build", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            regeneration_capability=regeneration_capability,
        )

def _prepare_google_assets_for_up(args: argparse.Namespace) -> dict[str, Any]:
    provider = args.config.google_services_provider
    release = args.config.google_services_release
    if provider == PROVIDER_NONE:
        return {"ok": True, "skipped": True}
    spec = load_release_spec(args.context.project_root, release)
    if spec.availability != AVAILABILITY_PRODUCTION:
        raise GoogleServicesError(
            "google_services_release_retired",
            "the configured Google services release is retired; create a new instance",
        )
    if bool(args.dry_run) or bool(args.skip_build):
        quick_validate_assets(args.context.project_root, spec)
        return {"ok": True, "downloaded": False, "existing": True}
    _write_up_progress(
        {
            "schema": "dev.xenoid.progress/v1",
            "command": "up",
            "phase": "google-assets",
            "state": "started",
            "durationMs": 0,
            "detail": "acquiring",
        }
    )
    result = ensure_google_services_assets(args.context.project_root, spec)
    _write_up_progress(
        {
            "schema": "dev.xenoid.progress/v1",
            "command": "up",
            "phase": "google-assets",
            "state": "passed",
            "durationMs": 0,
            "detail": (
                "downloaded"
                if result.get("downloaded") is True
                else "ready"
            ),
        }
    )
    return result


def _complete_clone_identity_for_up(
    args: argparse.Namespace,
    manager: RuntimeManager,
    converge: Callable[[], dict[str, Any]],
    regenerate: Callable[[argparse.Namespace], dict[str, Any]],
) -> Optional[dict[str, Any]]:
    SnapshotStore.assert_runtime_mutation_allowed(manager, allow_clone_identity=True)
    if not SnapshotStore.has_clone_identity_intent(manager):
        return None

    def converge_clone() -> dict[str, Any]:
        result = converge()
        if result.get("ok") is True and manager.cfg.google_services_provider == PROVIDER_MICROG:
            # Full convergence establishes the bound provider before acceptance.
            # A scrubbed clone can still have no GSF ID; v3 will seed it. Warm
            # and verify the destination binder before attempting v3 preflight.
            identity = manager.daemon_client(timeout=15.0).google_identity_status(timeout=15.0)
            if identity.get("ok") is not True:
                return {"ok": False, "error": "snapshot_clone_google_identity_unavailable"}
        return result

    return SnapshotStore(manager).complete_clone_identity(
        converge_clone,
        lambda operation_id: regenerate(argparse.Namespace(**{
            **vars(args), "operation_id": operation_id, "_operation_lock_held": True,
        })),
    )


def _up_locked_result(
    args: argparse.Namespace,
    manager: RuntimeManager,
    *,
    completing_clone: bool = False,
) -> dict[str, Any]:
    def regenerate(namespace: argparse.Namespace) -> dict[str, Any]:
        try:
            return _execute_device_regeneration(namespace)
        except (IdentityError, InstanceError, LocationError, StorageError) as exc:
            return _regeneration_exception_result(args.context, exc)

    if not args.dry_run and not completing_clone:
        clone = _complete_clone_identity_for_up(
            args, manager,
            lambda: _up_locked_result(args, manager, completing_clone=True),
            regenerate,
        )
        if clone is not None:
            return clone

    # Resume a pending v3 transaction before acquisition of any Google assets.
    try:
        regeneration = RegenerationJournal(args.context).load()
    except IdentityError as exc:
        return _regeneration_exception_result(args.context, exc)
    if regeneration is not None:
        return _regeneration_dry_run_result(regeneration) if args.dry_run else regenerate(args)
    try:
        _prepare_google_assets_for_up(args)
    except GoogleServicesError as exc:
        return exc.as_dict()
    return _execute_convergence(args, manager=manager)


def _up_result(args: argparse.Namespace, manager: RuntimeManager) -> dict[str, Any]:
    engine = (
        {"ok": manager.engine_reachable(), "started": False, "error": "engine_unavailable"}
        if args.dry_run
        else manager.ensure_engine_started()
    )
    if engine.get("ok") is not True:
        return {"command": "up", "ok": False, "dryRun": args.dry_run, **engine}
    if engine.get("started") is True:
        _write_up_progress({
            "schema": "dev.xenoid.progress/v1", "command": "up", "phase": "engine",
            "state": "passed", "durationMs": 0, "detail": "started",
        })
    with cli_operation_lock(args):
        return _up_locked_result(args, manager)


def cmd_up(args: argparse.Namespace) -> int:
    result = _up_result(args, runtime(args))
    print_json(result)
    return 0 if result.get("ok") else 1



def cmd_linux_binderfs(args: argparse.Namespace) -> int:
    script = args.context.project_root / "scripts" / "setup-linux-binderfs.sh"
    cmd = [str(script)] + (["--dry-run"] if args.dry_run else [])
    proc = run_bounded(
        cmd,
        cwd=args.context.project_root,
        env=command_env(args),
        deadline=time.monotonic() + 900.0,
        project_root=args.context.project_root,
    )
    result = {"ok": proc.ok, "state": proc.state, "errorCode": proc.error_code, "returncode": proc.returncode, "stdout": proc.stdout_tail, "stderr": proc.stderr_tail}
    print_json(result)
    return 0 if result.get("ok") else 1




def cmd_runtime_context(args: argparse.Namespace) -> int:
    result = runtime(args).make_runtime_context(args.image)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_make_rootfs(args: argparse.Namespace) -> int:
    result = runtime(args).ensure_rootfs_images()
    print_json(result)
    return 0 if result.get("ok") else 1


def _run_artifact_build(
    args: argparse.Namespace,
    targets: tuple[str, ...],
    *,
    force: bool = False,
) -> int:
    environment = command_env(args)
    legacy_default = args.project_root / ".xenoid" / "config.json"
    if instance_config_path(args.project_root, args.instance_name).is_file() or (
        args.instance_name == "default" and legacy_default.is_file()
    ):
        context, cfg, lease = resolve_instance(
            args.instance_name,
            project_root=args.project_root,
        )
        environment = RuntimeManager(context, cfg, lease).docker_env()
    result = ArtifactBuilder(
        args.project_root,
        environment=environment,
    ).ensure(targets, force=force)
    print_json(result)

    target_results = result.get("targets")
    if not isinstance(target_results, dict):
        return 1
    expected_targets = set(targets)
    if set(target_results) != expected_targets:
        return 1
    successful = all(
        isinstance(target_results[target], dict)
        and target_results[target].get("status") in {"built", "reused"}
        for target in targets
    )
    return 0 if (
        result.get("schema") == "dev.xenoid.artifacts/v1"
        and result.get("ok") is True
        and result.get("status") == "passed"
        and successful
    ) else 1


def cmd_build_target(args: argparse.Namespace) -> int:
    target = args.artifact_target
    if target not in TARGETS:
        result = {
            "schema": "dev.xenoid.artifacts/v1",
            "ok": False,
            "status": "failed",
            "manifestSha256": None,
            "targets": {
                str(target): {
                    "status": "failed",
                    "durationMs": 0,
                    "code": "artifact_target_unknown",
                },
            },
        }
        print_json(result)
        return 1
    return _run_artifact_build(
        args,
        (target,),
        force=bool(getattr(args, "artifact_force", False)),
    )


def cmd_verify_release(args: argparse.Namespace) -> int:
    script = args.project_root / "scripts" / "verify-release.py"
    proc = run_bounded(
        [str(script), args.archive],
        cwd=args.project_root,
        env=command_env(args),
        deadline=time.monotonic() + 600.0,
        project_root=args.project_root,
    )
    if proc.stdout_tail:
        print(proc.stdout_tail)
    if proc.stderr_tail:
        print(proc.stderr_tail, file=sys.stderr)
    return 0 if proc.ok else (proc.returncode or 1)


def cmd_package_release(args: argparse.Namespace) -> int:
    try:
        version = validate_release_version(args.version)
    except ValueError:
        print_json({
            "ok": False,
            "code": "release_version_invalid",
            "error": "release_version_invalid",
        })
        return 2
    if version != __version__:
        print_json({
            "ok": False,
            "code": "release_version_mismatch",
            "error": "release_version_mismatch",
            "requestedVersion": version,
            "packageVersion": __version__,
        })
        return 2
    script = args.project_root / "scripts" / "package-release.sh"
    proc = run_bounded(
        [str(script), version],
        cwd=args.project_root,
        env={**command_env(args), "REL": ""},
        deadline=time.monotonic() + 7200.0,
        project_root=args.project_root,
    )
    stdout = proc.stdout_tail.strip()
    result = {
        "ok": proc.ok,
        "returncode": proc.returncode,
        "state": proc.state,
        "errorCode": proc.error_code,
        "stdout": stdout,
        "stderr": proc.stderr_tail.strip(),
        "archive": stdout.splitlines()[-1] if stdout else None,
    }
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_build_all(args: argparse.Namespace) -> int:
    return _run_artifact_build(
        args,
        ALL_TARGETS,
        force=bool(getattr(args, "force", False)),
    )




def cmd_init(args: argparse.Namespace) -> int:
    overrides = {
        key: value
        for key, value in {
            "image": args.image,
            "backend": args.backend,
            **{field: getattr(args, field) for field in RUNTIME_RESOURCE_FIELDS},
        }.items()
        if value is not None
    }
    if bool(args.no_google_services):
        overrides.update(
            {
                "google_services_provider": PROVIDER_NONE,
                "google_services_release": PROVIDER_NONE,
            }
        )
    clone_data = args.clone_data or args.from_snapshot is not None
    if (args.keep_device_identity and not clone_data) or (
        clone_data and (args.from_instance is None or args.config is not None)
    ):
        raise InstanceError("invalid_snapshot_clone_request", "data cloning requires --from and cannot use --config")
    if clone_data:
        source = RuntimeManager(*resolve_instance(
            args.from_instance, project_root=args.project_root, migrate_legacy=False,
        ))
        result = SnapshotStore(source).clone(
            args.instance_name,
            source_snapshot=args.from_snapshot,
            keep_device_identity=args.keep_device_identity,
            overrides=overrides,
        )
        print_json(result)
        return 0 if result.get("ok") is True else 1
    context, cfg, lease = initialize_instance(
        args.instance_name,
        project_root=args.project_root,
        overrides=overrides,
        template_path=getattr(args, "config", None),
        from_instance=getattr(args, "from_instance", None),
    )
    print_json(
        {
            "ok": True,
            "instance": context.public_dict(),
            "slot": lease.slot,
            "config": cfg,
        }
    )
    return 0


def cmd_instance_list(args: argparse.Namespace) -> int:
    print_json({
        "ok": True,
        "instances": list_instances(project_root=args.project_root),
    })
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    dry_run = bool(getattr(args, "dry_run", False))
    engine = runtime(args).delete_owned_runtime(dry_run=dry_run)
    if engine.get("ok") is not True:
        print_json({
            "schema": "dev.xenoid.instance-delete/v1",
            "ok": False,
            "dryRun": dry_run,
            "instance": args.context.public_dict(),
            "engine": engine,
            "error": engine.get("error", "resource_conflict"),
        })
        return 1
    if dry_run:
        print_json({
            "schema": "dev.xenoid.instance-delete/v1",
            "ok": True,
            "dryRun": True,
            "instance": args.context.public_dict(),
            "engine": engine,
            "record": {
                "slot": args.lease.slot,
                "configPresent": args.context.config_path.is_file(),
                "statePresent": args.context.state_root.is_dir(),
            },
        })
        return 0
    record = delete_instance_record(args.context)
    print_json({
        "schema": "dev.xenoid.instance-delete/v1",
        "ok": True,
        "dryRun": False,
        "instance": args.context.public_dict(),
        "engine": engine,
        "record": record,
    })
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    print_json({
        "ok": True,
        "instance": args.context.public_dict(),
        "config": args.config,
    })
    return 0


def cmd_config_set(args: argparse.Namespace) -> int:
    overrides = {
        "backend": args.backend,
        "image": args.image,
        "runtime_image_tag": args.runtime_image_tag,
        "auto_build_runtime_image": args.auto_build_runtime_image,
        "docker_context": args.docker_context,
        "network_dns_servers": args.network_dns_servers,
        **{field: getattr(args, field) for field in RUNTIME_RESOURCE_FIELDS},
    }
    cfg = merge_config(args.context, overrides)
    save_config(args.context, cfg)
    args.config = cfg
    print_json({
        "ok": True,
        "instance": args.context.public_dict(),
        "config": cfg,
    })
    return 0

def cmd_google_services_import(args: argparse.Namespace) -> int:
    result = import_mindthegapps(
        args.context.project_root,
        Path(args.archive).expanduser(),
        Path(args.certificate).expanduser(),
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_import_microg(args: argparse.Namespace) -> int:
    result = import_microg(
        args.context.project_root,
        Path(args.gmscore).expanduser(),
        Path(args.gsfproxy).expanduser(),
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_status(args: argparse.Namespace) -> int:
    result = runtime(args).google_services_status(
        require_runtime=bool(args.require_runtime),
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_rollback_store(args: argparse.Namespace) -> int:
    result = runtime(args).rollback_google_play_store()
    print_json(result)
    return 0 if result.get("ok") else 1


def _google_services_enable_result(args: argparse.Namespace) -> dict[str, Any]:
    spec = load_release_spec(args.context.project_root, args.release)
    if spec.availability != AVAILABILITY_PRODUCTION:
        raise GoogleServicesError(
            "google_services_release_retired",
            "the requested Google services release is retired and cannot be newly selected",
        )
    if (
        args.config.google_services_provider == spec.provider
        and args.config.google_services_release == args.release
    ):
        result = runtime(args).google_services_status()
        result["unchanged"] = True
        result["runtimeReady"] = bool(result.get("ready"))
        result["runtimeError"] = result.get("error")
        result["ok"] = bool(result.get("configured") and result.get("hostReady"))
        return result
    quick_validate_assets(args.context.project_root, spec)
    mutable = runtime(args).google_services_configuration_mutable()
    if mutable.get("ok") is not True:
        return mutable
    cfg = merge_config(
        args.context,
        {
            "google_services_provider": spec.provider,
            "google_services_release": args.release,
            "auto_build_runtime_image": True,
        },
    )
    save_config(args.context, cfg)
    args.config = cfg
    manager = RuntimeManager(args.context, cfg, args.lease)
    manager.operation_lock_held = bool(
        getattr(args, "_operation_lock_held", False)
    )
    result = manager.google_services_status()
    result["changed"] = True
    result["runtimeReady"] = bool(result.get("ready"))
    result["runtimeError"] = result.get("error")
    result["error"] = None
    result["ok"] = True
    result["nextActions"] = [
        f"./xenoid --instance {args.context.instance_name} up"
    ]
    return result


def cmd_google_services_enable(args: argparse.Namespace) -> int:
    result = _google_services_enable_result(args)
    print_json(result)
    return 0 if result.get("ok") else 1


def _google_services_disable_result(args: argparse.Namespace) -> dict[str, Any]:
    if (
        args.config.google_services_provider == PROVIDER_NONE
        and args.config.google_services_release == PROVIDER_NONE
    ):
        result = runtime(args).google_services_status()
        result["unchanged"] = True
        return result
    mutable = runtime(args).google_services_configuration_mutable()
    if mutable.get("ok") is not True:
        return mutable
    cfg = merge_config(
        args.context,
        {
            "google_services_provider": PROVIDER_NONE,
            "google_services_release": PROVIDER_NONE,
        },
    )
    save_config(args.context, cfg)
    args.config = cfg
    manager = RuntimeManager(args.context, cfg, args.lease)
    manager.operation_lock_held = bool(
        getattr(args, "_operation_lock_held", False)
    )
    result = manager.google_services_status()
    result["changed"] = True
    return result


def cmd_google_services_disable(args: argparse.Namespace) -> int:
    result = _google_services_disable_result(args)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_registry(args: argparse.Namespace) -> int:
    print_json({"ok": True, "releases": registry_public()})
    return 0



def cmd_runtime_build_image(args: argparse.Namespace) -> int:
    mgr = runtime(args)
    if args.dry_run:
        try:
            record = mgr.runtime_image_input_record(args.image)
            result = {"ok": True, "dryRun": True, **record}
        except (InstanceError, OSError, RuntimeError, ValueError) as exc:
            result = {
                "ok": False,
                "dryRun": True,
                "error": getattr(exc, "code", "runtime_image_input_invalid"),
                "message": str(exc),
            }
    else:
        result = mgr.ensure_runtime_image(args.image)
    print_json(result)
    return 0 if result.get("ok") else 1




def cmd_start(args: argparse.Namespace) -> int:
    mgr = runtime(args)
    with cli_operation_lock(args):
        result = mgr.start(dry_run=args.dry_run, wait=not args.no_wait, install_daemon_apk=args.install_daemon, start_colima=args.start_colima, adb_root=not args.no_adb_root, skip_preflight=args.skip_preflight, recreate=args.recreate, defer_proxy=False)
    print_json(result)
    return 0 if result.get("ok") or args.dry_run else 1


def cmd_stop(args: argparse.Namespace) -> int:
    with cli_operation_lock(args):
        result = runtime(args).stop()
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_logs(args: argparse.Namespace) -> int:
    result = runtime(args).runtime_logs(args.out_dir)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_view(args: argparse.Namespace) -> int:
    if args.web:
        if not 1 <= args.port <= 65535:
            raise InstanceError("listen_port_invalid")
        host = "[::1]" if args.bind == "::1" else args.bind
        url = f"http://{host}:{args.port}/"
        try:
            opened = webbrowser.open(url)
        except OSError:
            opened = False
        print_json({"ok": opened, "url": url, **({} if opened else {"error": "browser_open_failed"})})
        return 0 if opened else 1
    result = runtime(args).view()
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_console(args: argparse.Namespace) -> int:
    from .remote_service import ServiceError, serve_console

    try:
        return serve_console(
            args.project_root,
            bind=args.bind,
            port=args.port,
            open_browser=args.open_browser,
        )
    except ServiceError as exc:
        raise InstanceError(exc.code) from exc


def cmd_screenshot(args: argparse.Namespace) -> int:
    image = transport_client(args).screenshot(args.max_size, args.format, args.quality)
    error = _atomic_write_private_output(args.out, image, operation="screenshot")
    if error is not None:
        print_json({"ok": False, "error": error})
        return 1
    print_json({
        "ok": True, "bytes": len(image), "format": args.format,
        "sha256": hashlib.sha256(image).hexdigest(),
    })
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    store = SnapshotStore(runtime(args))
    if args.snapshot_action == "list":
        result = store.list()
    elif args.snapshot_action == "create":
        result = store.create(args.name, description=args.description)
    elif args.snapshot_action == "restore":
        result = store.restore(args.name)
    else:
        result = store.delete(args.name)
    print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_prune_backups(args: argparse.Namespace) -> int:
    result = SnapshotStore(runtime(args)).prune_backups()
    print_json(result)
    return 0 if result.get("ok") is True else 1


class _FleetUpExecutor:
    def __init__(self, manager: RuntimeManager):
        self.manager = manager

    def run(self, *, skip_build: bool = False, dry_run: bool = False) -> dict[str, Any]:
        manager = self.manager
        args = argparse.Namespace(
            context=manager.context, config=manager.cfg, lease=manager.lease,
            project_root=manager.context.project_root, instance_name=manager.context.instance_name,
            skip_build=skip_build, dry_run=dry_run, _operation_lock_held=True,
        )
        return _up_result(args, manager)


def _guard_fleet_mutation(target: Any, manager: RuntimeManager, action: str) -> None:
    # Each worker owns its instance lock. Up and snapshot actions own their
    # recovery protocols and cannot be blocked by their own pending receipts.
    if action not in {"up", "snapshot"}:
        SnapshotStore.assert_runtime_mutation_allowed(manager)
    if action != "up":
        try:
            state = RegenerationJournal(target.context).load()
        except IdentityError as exc:
            raise FleetError(exc.code) from exc
        if state is not None:
            raise FleetError("device_regeneration_pending")
    manager.migrate_legacy_token_state()


def _fleet_daemon_client(context: Any, lease: Any, manager: RuntimeManager) -> DaemonClient:
    _require_daemon_bootstrap(manager)
    return daemon(argparse.Namespace(context=context, lease=lease), manager)


def _public_fleet_result(result: dict[str, Any]) -> dict[str, Any]:
    # Batch results may include subprocess diagnostics or echoed arguments.
    def sanitize(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: sanitize(item)
                for key, item in value.items()
                if key not in {"command", "env", "script", "stderr", "stdout"}
                and not key.lower().endswith(("path", "token", "secret", "password"))
            }
        if isinstance(value, list):
            return [sanitize(item) for item in value]
        return value

    for row in result.get("results", ()):
        if row["ok"] is True:
            row["result"] = sanitize(row["result"])
        elif not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", row["error"]):
            row["error"] = f"fleet_{result['action']}_failed"
    return result


def cmd_fleet(args: argparse.Namespace) -> int:
    targets = {"instances": args.instances, "all_instances": args.all_instances}
    action = args.fleet_action
    try:
        if args.concurrency < 1:
            raise FleetError("invalid_concurrency")
        fleet = FleetOrchestrator(
            args.project_root, concurrency=args.concurrency, executor_factory=_FleetUpExecutor,
            daemon_factory=_fleet_daemon_client,
            mutation_guard=None if getattr(args, "dry_run", False) else _guard_fleet_mutation,
        )
        if action == "run":
            script_path = Path(args.script).expanduser()
            result = fleet.run(
                script=_read_automation_source(script_path), name=script_path.name, **targets,
            )
        else:
            result = fleet.run_action(action, **targets, **{
                key: getattr(args, key)
                for key in ("skip_build", "dry_run", "apk_path", "country_code", "converge",
                            "operation", "name", "description")
                if hasattr(args, key)
            })
    except FleetError as exc:
        result = exc.as_dict()
    except InstanceError as exc:
        result = FleetError(exc.code).as_dict()
    print_json(_public_fleet_result(result))
    return 0 if result.get("ok") is True else 1


def _status_recommended_action(result: Mapping[str, Any]) -> str:
    current = result.get("recommendedAction")
    allowed = {
        "no-op",
        "resume",
        "start",
        "create",
        "recreate",
        "image-required",
        "daemon-only",
        "daemon-incompatible",
        "helper-only",
        "proxy-recovery",
        "protection-maintenance",
        "legacy-regeneration-recovery",
        "resource-conflict",
    }
    if isinstance(current, str) and current in allowed:
        return current
    if result.get("pendingJournalPhase") or result.get("pendingJournal"):
        return "resume"
    error = result.get("error")
    if error in {"resource_conflict", "ownership_mismatch", "runtime_identity_mismatch"}:
        return "resource-conflict"
    if error == "device_regeneration_legacy_pending":
        return "legacy-regeneration-recovery"
    if error == "daemon_seed_contract_incompatible":
        return "daemon-incompatible"
    if error == "shared_protection_reload_requires_maintenance":
        return "protection-maintenance"
    if isinstance(error, str) and error.startswith("proxy_"):
        return "proxy-recovery"
    runtime_image = result.get("runtimeImage")
    if isinstance(runtime_image, Mapping) and runtime_image.get("ok") is not True:
        return "image-required"
    if result.get("running") is True:
        return (
            "no-op"
            if result.get("containerContractMatches", True) is True
            else "recreate"
        )
    if "containerContractMatches" in result:
        return (
            "start"
            if result.get("containerContractMatches") is True
            else "recreate"
        )
    return "create"


def cmd_status(args: argparse.Namespace) -> int:
    result = runtime(args).status()
    result["recommendedAction"] = _status_recommended_action(result)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_adb(args: argparse.Namespace) -> int:
    result = runtime(args).adb(args.adb_args)
    print_json(result)
    return 0 if result.get("ok") else 1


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
        code = _bootstrap_error(reconciled)
        raise InstanceError(code, code)


def bootstrap_client(args: argparse.Namespace) -> DaemonClient:
    manager = runtime(args)
    _require_daemon_bootstrap(manager)
    return daemon(args, manager)


def transport_client(args: argparse.Namespace) -> DaemonClient:
    """Read-only daemon client: establish the read transport but never repair.

    Status reads are strictly observational. They set up the adb port forward
    and confirm public transport readiness, but never run the bootstrap
    sequence, so a read never restarts rootd, relaunches the Activity, or
    reconciles components. Recovery is an explicit `xenoid up`.
    """
    manager = runtime(args)
    forwarded = manager.forward_daemon_port(timeout=5.0)
    if not isinstance(forwarded, dict) or forwarded.get("ok") is not True:
        raise InstanceError("daemon_unreachable", "daemon_unreachable")
    client = daemon(args, manager)
    transport = client.transport(timeout=5.0)
    if not isinstance(transport, dict) or transport.get("transportReady") is not True:
        raise InstanceError("daemon_unreachable", "daemon_unreachable")
    return client


def cmd_daemon_ensure(args: argparse.Namespace) -> int:
    mgr = runtime(args)
    bootstrap = mgr.reconcile_bootstrap()
    proxy = (
        mgr.reconcile_proxy_desired()
        if bootstrap.get("controlReady") is True
        else {"ok": False, "skipped": True}
    )
    result = {
        "ok": bool(bootstrap.get("ok") and proxy.get("ok")),
        "bootstrap": bootstrap,
        "proxyConverged": proxy,
    }
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_daemon_health(args: argparse.Namespace) -> int:
    result = daemon(args).health()
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_daemon_install(args: argparse.Namespace) -> int:
    mgr = runtime(args)
    install = mgr.install_daemon(args.apk)
    bootstrap = (
        mgr.reconcile_bootstrap()
        if install.get("ok")
        else {"ok": False, "skipped": True}
    )
    proxy = (
        mgr.reconcile_proxy_desired()
        if bootstrap.get("controlReady") is True
        else {"ok": False, "skipped": True}
    )
    if proxy.get("ok") is not True:
        mgr._discard_pending_proxy_restore()
    result = {
        "ok": all(bool(step.get("ok")) for step in (install, bootstrap, proxy)),
        "install": install,
        "bootstrap": bootstrap,
        "proxyConverged": proxy,
    }
    print_json(result)
    return 0 if result["ok"] else 1


def cmd_daemon_start(args: argparse.Namespace) -> int:
    mgr = runtime(args)
    bootstrap = mgr.reconcile_bootstrap()
    proxy = (
        mgr.reconcile_proxy_desired()
        if bootstrap.get("controlReady") is True
        else {"ok": False, "skipped": True}
    )
    result = {
        "ok": bool(bootstrap.get("ok") and proxy.get("ok")),
        "bootstrap": bootstrap,
        "proxyConverged": proxy,
    }
    print_json(result)
    return 0 if result["ok"] else 1
_PROXY_ENDPOINT_SCHEMES = {"http", "https", "socks5", "socks5h"}
_PROXY_URI_SCHEMES = {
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
_PROXY_CLASH_KEYS = {
    "proxies",
    "proxy-groups",
    "proxy-providers",
}
_PROXY_PRIVATE_KEYS = {
    "authorization",
    "ciphertext",
    "cookie",
    "header",
    "headers",
    "key",
    "masterkey",
    "password",
    "path",
    "privatekey",
    "source",
    "sourcevalue",
    "stagingpath",
    "subscription",
    "token",
    "uri",
    "url",
    "userinfo",
    "value",
}


def _proxy_failure(code: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": code}
def _is_stable_proxy_code(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and "a" <= value[0] <= "z"
        and all(("a" <= ch <= "z") or ch.isdigit() or ch == "_" for ch in value)
    )
def _is_sensitive_proxy_text(value: str) -> bool:
    lowered = value.lower()
    if "://" in lowered or value.startswith(("/", "~/")):
        return True
    if "@" in value:
        userinfo = value.split("@", 1)[0]
        if ":" in userinfo and not any(ch.isspace() for ch in userinfo):
            return True
    return False






def _sanitize_proxy_result(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _is_sensitive_proxy_text(name):
                continue
            normalized = "".join(ch for ch in name.lower() if ch.isalnum())
            private = (
                normalized in _PROXY_PRIVATE_KEYS
                or normalized.endswith(
                    (
                        "authorization",
                        "ciphertext",
                        "cookie",
                        "headers",
                        "masterkey",
                        "password",
                        "privatekey",
                        "sourcevalue",
                        "stagingpath",
                        "token",
                        "userinfo",
                    )
                )
            )
            if private:
                continue
            if normalized in ("error", "message") and not _is_stable_proxy_code(item):
                clean[name] = "proxy_request_failed"
            else:
                clean[name] = _sanitize_proxy_result(item)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize_proxy_result(item) for item in value]
    if isinstance(value, str) and _is_sensitive_proxy_text(value):
        return "[redacted]"
    return value


def _emit_proxy_result(result: dict[str, Any]) -> int:
    sanitized = _sanitize_proxy_result(result)
    if not isinstance(sanitized, dict):
        sanitized = _proxy_failure("proxy_request_failed")
    print_json(sanitized)
    return 0 if sanitized.get("ok") is True else 1


def _call_proxy_daemon(
    args: argparse.Namespace,
    operation: Callable[[DaemonClient], dict[str, Any]],
) -> dict[str, Any]:
    try:
        client = bootstrap_client(args)
        result = operation(client)
    except InstanceError as exc:
        return _proxy_failure(exc.code)
    except Exception:
        return _proxy_failure("daemon_unreachable")
    if not isinstance(result, dict):
        return _proxy_failure("daemon_response_invalid")
    return result
def _call_proxy_controller(
    args: argparse.Namespace,
    operation: Callable[[ProxyController], dict[str, Any]],
    *,
    require_bootstrap: bool = True,
) -> dict[str, Any]:
    try:
        manager = runtime(args)
        if require_bootstrap:
            reconciled = manager.reconcile_bootstrap()
            if (
                not isinstance(reconciled, dict)
                or reconciled.get("transportReady") is not True
                or reconciled.get("controlReady") is not True
            ):
                return _proxy_failure(_bootstrap_error(reconciled))
        controller = ProxyController(
            args.context,
            args.config,
            args.lease,
            manager,
            daemon(args, manager),
        )
        result = operation(controller)
    except InstanceError as exc:
        return _proxy_failure(exc.code)
    except Exception:
        return _proxy_failure("proxy_reconcile_failed")
    if not isinstance(result, dict):
        return _proxy_failure("proxy_reconcile_failed")
    return result




def _read_bounded_proxy_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    remaining = PROXY_MAX_SOURCE_BYTES + 1
    while remaining > 0:
        chunk = os.read(fd, min(64 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_proxy_source_file(value: str) -> tuple[Optional[str], Optional[str]]:
    fd: Optional[int] = None
    try:
        source_path = os.path.expanduser(os.fspath(value))
        before = os.lstat(source_path)
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o600
        ):
            return None, "source_file_invalid"
        if before.st_size > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(source_path, flags)
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            return None, "source_file_invalid"
        raw = _read_bounded_proxy_fd(fd)
        after = os.fstat(fd)
        if (
            len(raw) > PROXY_MAX_SOURCE_BYTES
            or after.st_size > PROXY_MAX_SOURCE_BYTES
        ):
            return None, "source_too_large"
        if (
            not raw
            or not stat.S_ISREG(after.st_mode)
            or after.st_uid != os.getuid()
            or stat.S_IMODE(after.st_mode) != 0o600
            or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or after.st_size != len(raw)
        ):
            return None, "source_file_invalid"
        return raw.decode("utf-8"), None
    except UnicodeError:
        return None, "source_invalid"
    except (OSError, TypeError, ValueError):
        return None, "source_file_invalid"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_proxy_stdin() -> tuple[Optional[str], Optional[str]]:
    try:
        binary_stream = getattr(sys.stdin, "buffer", None)
        if binary_stream is not None:
            raw = binary_stream.read(PROXY_MAX_SOURCE_BYTES + 1)
        else:
            raw = sys.stdin.read(PROXY_MAX_SOURCE_BYTES + 1).encode("utf-8")
        if len(raw) > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
        if not raw:
            return None, "source_invalid"
        return raw.decode("utf-8"), None
    except UnicodeError:
        return None, "source_invalid"
    except (OSError, ValueError):
        return None, "source_read_failed"


def _read_proxy_prompt() -> tuple[Optional[str], Optional[str]]:
    try:
        value = getpass.getpass("Proxy source: ")
    except (EOFError, KeyboardInterrupt, OSError):
        return None, "source_read_failed"
    try:
        if not value:
            return None, "source_invalid"
        if len(value.encode("utf-8")) > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
    except UnicodeError:
        return None, "source_invalid"
    return value, None


def _uri_lines_kind(text: str) -> Optional[str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    schemes: list[str] = []
    for line in lines:
        try:
            parsed = urlsplit(line)
        except ValueError:
            return None
        scheme = parsed.scheme.lower()
        if (
            scheme not in _PROXY_URI_SCHEMES
            or not line.lower().startswith(f"{scheme}://")
        ):
            return None
        schemes.append(scheme)
    if len(lines) == 1 and schemes[0] in _PROXY_ENDPOINT_SCHEMES:
        return "endpoint"
    return "uri_list"


def _infer_proxy_kind(text: str) -> Optional[str]:
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return None
    try:
        parsed_json = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        parsed_json = None
    if (
        isinstance(parsed_json, dict)
        and any(key in parsed_json for key in _PROXY_CLASH_KEYS)
    ):
        return "clash"

    top_level_keys: set[str] = set()
    for line in stripped.splitlines():
        if not line or line[0].isspace() or ":" not in line:
            continue
        key = line.split(":", 1)[0].strip()
        if key:
            top_level_keys.add(key)
    if top_level_keys.intersection(_PROXY_CLASH_KEYS):
        return "clash"

    direct = _uri_lines_kind(stripped)
    if direct is not None:
        return direct

    compact = "".join(stripped.split())
    if compact and all(ch.isalnum() or ch in "+/=_-" for ch in compact):
        standard = compact.replace("-", "+").replace("_", "/")
        standard += "=" * ((-len(standard)) % 4)
        try:
            decoded = base64.b64decode(standard, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError, ValueError):
            decoded = ""
        if _uri_lines_kind(decoded) is not None:
            return "uri_list"
    return None


def _proxy_source_input(
    args: argparse.Namespace,
) -> tuple[Optional[str], Optional[str]]:
    if getattr(args, "prompt", False):
        return _read_proxy_prompt()
    if getattr(args, "stdin", False):
        return _read_proxy_stdin()
    file_value = getattr(args, "source_file", None)
    if file_value is None:
        file_value = getattr(args, "file", None)
    if not isinstance(file_value, str):
        return None, "source_file_invalid"
    return _read_proxy_source_file(file_value)


def _atomic_write_private_output(target: str, data: bytes, *, operation: str) -> Optional[str]:
    invalid = f"{operation}_target_invalid"
    failed = f"{operation}_failed"
    directory_fd: Optional[int] = None
    temporary_name: Optional[str] = None
    temporary_fd: Optional[int] = None
    try:
        expanded = os.path.expanduser(os.fspath(target))
        parent, name = os.path.split(expanded)
        if not name or name in (".", ".."):
            return invalid
        directory_fd = os.open(
            parent or ".",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            before = None
        if before is not None and not stat.S_ISREG(before.st_mode):
            return invalid

        for _ in range(32):
            candidate = f".{name}.tmp-{secrets.token_hex(8)}"
            try:
                temporary_fd = os.open(
                    candidate,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0),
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
            written = os.write(temporary_fd, view)
            if written <= 0:
                return failed
            view = view[written:]
        os.fchmod(temporary_fd, 0o600)
        os.fsync(temporary_fd)
        os.close(temporary_fd)
        temporary_fd = None

        try:
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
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

        os.replace(
            temporary_name,
            name,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
        )
        temporary_name = None
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
        return None
    except (OSError, TypeError, ValueError):
        return failed
    finally:
        if temporary_fd is not None:
            try:
                os.close(temporary_fd)
            except OSError:
                pass
        if directory_fd is not None and temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except OSError:
                pass
        if directory_fd is not None:
            try:
                os.close(directory_fd)
            except OSError:
                pass


def cmd_proxy_status(args: argparse.Namespace) -> int:
    result = _call_proxy_controller(
        args,
        lambda controller: controller.status(check=args.check),
    )
    return _emit_proxy_result(result)


def cmd_proxy_set(args: argparse.Namespace) -> int:
    source, error = _proxy_source_input(args)
    if error is not None or source is None:
        return _emit_proxy_result(_proxy_failure(error or "source_invalid"))
    kind = args.kind or _infer_proxy_kind(source)
    if kind is None:
        return _emit_proxy_result(_proxy_failure("source_invalid"))
    result = _call_proxy_controller(
        args,
        lambda controller: controller.set_source(
            kind,
            source,
            args.enable,
            selected_node=args.name or "",
            udp_allowed=args.udp,
            allow_insecure_http=args.allow_insecure_http,
            ipv6_allowed=args.ipv6,
        ),
    )
    return _emit_proxy_result(result)


def cmd_proxy_enabled(args: argparse.Namespace) -> int:
    result = _call_proxy_controller(
        args,
        lambda controller: controller.set_enabled(args.proxy_enabled),
    )
    return _emit_proxy_result(result)


def cmd_proxy_clear(args: argparse.Namespace) -> int:
    return _emit_proxy_result(
        _call_proxy_controller(
            args,
            lambda controller: controller.clear(
                discard_unreadable_state=args.discard_unreadable_state
            ),
        )
    )


def cmd_proxy_reconcile(args: argparse.Namespace) -> int:
    return _emit_proxy_result(
        _call_proxy_controller(args, lambda controller: controller.reconcile_desired())
    )


def cmd_proxy_list(args: argparse.Namespace) -> int:
    status_result = _call_proxy_controller(
        args,
        lambda controller: controller.reconcile_for_list(),
    )
    if not status_result.get("ok"):
        return _emit_proxy_result(status_result)
    report = status_result.get("report")
    nodes: list[str] = []
    node_count = 0
    selected = ""
    if isinstance(report, dict):
        observed_nodes = report.get("nodes")
        if isinstance(observed_nodes, list):
            nodes = [node for node in observed_nodes if isinstance(node, str)]
        observed_count = report.get("nodeCount")
        if isinstance(observed_count, int) and not isinstance(observed_count, bool):
            node_count = max(0, observed_count)
        observed_selected = report.get("selectedNode")
        if isinstance(observed_selected, str):
            selected = observed_selected
    if not nodes and isinstance(selected, str) and selected and node_count > 0:
        nodes = [selected]
    return _emit_proxy_result(
        {
            "ok": True,
            "nodeCount": node_count,
            "selectedNode": selected if isinstance(selected, str) else "",
            "nodes": nodes,
            "complete": len(nodes) == node_count,
        }
    )


def cmd_proxy_select(args: argparse.Namespace) -> int:
    return _emit_proxy_result(
        _call_proxy_controller(args, lambda controller: controller.select(args.name))
    )


def cmd_proxy_export(args: argparse.Namespace) -> int:
    exported = _call_proxy_daemon(args, lambda client: client.proxy_export())
    if not exported.get("ok"):
        return _emit_proxy_result(exported)
    source = exported.get("source")
    if not isinstance(source, dict):
        return _emit_proxy_result(_proxy_failure("source_missing"))
    kind = source.get("kind")
    value = source.get("value")
    if kind not in ("endpoint", "uri_list", "clash", "subscription") or not isinstance(value, str):
        return _emit_proxy_result(_proxy_failure("daemon_response_invalid"))
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        return _emit_proxy_result(_proxy_failure("daemon_response_invalid"))
    if not raw or len(raw) > PROXY_MAX_SOURCE_BYTES:
        return _emit_proxy_result(_proxy_failure("daemon_response_invalid"))
    error = _atomic_write_private_output(args.out, raw, operation="export")
    if error is not None:
        return _emit_proxy_result(_proxy_failure(error))
    return _emit_proxy_result(
        {
            "ok": True,
            "kind": kind,
            "digest": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
        }
    )


def cmd_proxy_prepare(args: argparse.Namespace) -> int:
    return _emit_proxy_result(
        _call_proxy_controller(
            args,
            lambda controller: controller.prepare(args.asset),
            require_bootstrap=False,
        )
    )

_CAMERA_PRIVATE_KEYS = {
    "bytes",
    "command",
    "digest",
    "path",
    "sha256",
    "token",
    "upload",
    "uri",
    "url",
}


def _sanitize_camera_result(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            normalized = "".join(ch for ch in str(key).lower() if ch.isalnum())
            private = (
                normalized in _CAMERA_PRIVATE_KEYS
                or normalized.endswith(("bytes", "command", "digest", "path", "sha256", "token", "uri", "url"))
                or normalized.startswith("original")
                or "decoder" in normalized
                or "mediabytes" in normalized
                or "stagingpath" in normalized
            )
            if not private:
                clean[str(key)] = _sanitize_camera_result(item)
        return clean
    if isinstance(value, list):
        return [_sanitize_camera_result(item) for item in value]
    return value


def _emit_camera_result(result: dict[str, Any]) -> int:
    sanitized = _sanitize_camera_result(result)
    if not isinstance(sanitized, dict):
        sanitized = {"ok": False, "error": "invalid camera response"}
    print_json(sanitized)
    return 0 if bool(sanitized.get("ok")) else 1


def _camera_ready(
    args: argparse.Namespace,
) -> tuple[Optional[RuntimeManager], Optional[DaemonClient], Optional[str]]:
    try:
        manager = runtime(args)
        reconciled = manager.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            return None, None, _bootstrap_error(reconciled, "camera_unavailable")
        return manager, daemon(args, manager), None
    except InstanceError as exc:
        return None, None, exc.code
    except Exception:
        return None, None, "camera_unavailable"

def _camera_request(call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        result = call()
    except Exception:
        return {"ok": False, "error": "camera request failed"}
    if not isinstance(result, dict):
        return {"ok": False, "error": "invalid camera response"}
    return result


def _start_camera_self_test(manager: RuntimeManager, client: DaemonClient) -> dict[str, Any]:
    try:
        permission = manager.grant_daemon_camera_permission()
    except Exception:
        permission = {"ok": False}
    if not permission.get("ok"):
        return {"ok": False, "error": "camera_permission_grant_failed"}
    run_id = secrets.token_hex(16)
    authorization = _camera_request(lambda: client.camera_self_test_start(run_id))
    if authorization.get("ok") is not True:
        return {**authorization, "runId": run_id, "state": "error"}
    try:
        launch = manager.launch_camera_self_test(run_id)
    except Exception:
        launch = {"ok": False}
    if not launch.get("ok"):
        return {"ok": False, "runId": run_id, "state": "error", "error": "camera_self_test_launch_failed"}
    return {"ok": True, "runId": run_id, "state": "running"}


def cmd_camera_status(args: argparse.Namespace) -> int:
    manager, client, bootstrap_error = _camera_ready(args)
    if manager is None or client is None:
        return _emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    if not args.check:
        return _emit_camera_result(_camera_request(client.camera_status))
    started = _start_camera_self_test(manager, client)
    if started.get("ok") is not True:
        return _emit_camera_result(started)
    run_id = started["runId"]

    deadline = time.monotonic() + 90.0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        status = _camera_request(lambda: client.camera_self_test_status(timeout=min(5.0, remaining)))
        if status.get("runId") == run_id:
            state = status.get("state")
            if state == "success":
                result = dict(status)
                result["ok"] = bool(status.get("ok"))
                if not result["ok"]:
                    result.setdefault("error", "camera self-test failed")
                return _emit_camera_result(result)
            if state == "error":
                result = dict(status)
                result["ok"] = False
                result.setdefault("error", "camera self-test failed")
                return _emit_camera_result(result)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.5, remaining))
    return _emit_camera_result({
        "ok": False,
        "runId": run_id,
        "state": "error",
        "error": "camera self-test timed out",
    })


def cmd_camera_set(args: argparse.Namespace) -> int:
    try:
        source = Path(args.file).expanduser().resolve(strict=True)
        source_stat = source.stat()
    except (OSError, RuntimeError, TypeError):
        return _emit_camera_result({
            "ok": False,
            "error": "camera source must be a nonempty regular file",
        })
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size <= 0:
        return _emit_camera_result({
            "ok": False,
            "error": "camera source must be a nonempty regular file",
        })

    manager, client, bootstrap_error = _camera_ready(args)
    if manager is None or client is None:
        return _emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )

    staging_path: Optional[str] = None
    result: dict[str, Any]
    try:
        staged = manager.stage_camera_source(source)
        if not staged.get("ok"):
            result = {"ok": False, "error": str(staged.get("error") or "camera source upload failed")}
        else:
            staging_path = staged.get("stagingPath")
            size = staged.get("size")
            digest = staged.get("sha256")
            if not isinstance(staging_path, str) or not isinstance(size, int) or not isinstance(digest, str):
                result = {"ok": False, "error": "camera source staging failed"}
            else:
                result = _camera_request(lambda: client.camera_source(args.kind, staging_path, size, digest))
    except Exception:
        result = {"ok": False, "error": "camera source staging failed"}
    finally:
        if staging_path is not None:
            try:
                manager.cleanup_camera_staging(staging_path)
            except Exception:
                pass
    return _emit_camera_result(result)


def cmd_camera_mode(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _camera_ready(args)
    if client is None:
        return _emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _emit_camera_result(_camera_request(lambda: client.camera_settings(args.mode)))


def cmd_camera_clear(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _camera_ready(args)
    if client is None:
        return _emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _emit_camera_result(_camera_request(lambda: client.camera_clear(args.kind)))


def cmd_camera_apply(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _camera_ready(args)
    if client is None:
        return _emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _emit_camera_result(_camera_request(client.camera_apply))


def _location_failure(code: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": code}


# Bounded control-plane failures may trigger one retry through the same
# listener/root/bootstrap coordinator path.
_LOCATION_REPAIRABLE_CODES = frozenset({
    "daemon_unreachable",
    "location_profile_publish_failed",
    "location_state_publish_failed",
    "location_property_publish_failed",
    "location_apn_publish_failed",
})


def _location_daemon_apk(args: argparse.Namespace) -> Optional[str]:
    apk = args.project_root / "daemon" / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    return str(apk) if apk.is_file() else None


def _location_epoch(manager: RuntimeManager) -> str:
    container_id = manager.location_runtime_container_id()
    return location_runtime_epoch(container_id) if container_id else ""


def _location_android_status(client: DaemonClient) -> Optional[dict[str, Any]]:
    try:
        status = client.location_status()
    except Exception:
        return None
    if not isinstance(status, dict) or status.get("ok") is not True:
        return None
    if status.get("state") == "absent":
        return None
    return status


def _location_error_code(result: Any, fallback: str) -> str:
    if isinstance(result, dict):
        for key in ("code", "error"):
            candidate = result.get(key)
            if isinstance(candidate, str):
                if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", candidate):
                    return candidate
                # Daemon exceptions arrive as "java.lang.IllegalStateException:
                # location_<code>"; recover the stable code token.
                embedded = re.search(r"location_[a-z0-9_]{1,63}", candidate)
                if embedded:
                    return embedded.group(0)
    return fallback


def _location_stage(
    store: LocationStateStore,
    client: DaemonClient,
    state: Mapping[str, Any],
    runtime_epoch: str,
    *,
    mark: bool,
) -> None:
    profile = store.target_profile(state)
    encoded = encode_profile_v1(profile)
    request = {
        "schema": STAGE_SCHEMA,
        "profile": profile,
        "encodedProfile": base64.b64encode(encoded).decode("ascii"),
        "profileDigest": profile["identityDigest"],
        "locationKey": profile["locationKey"],
        "runtimeEpoch": runtime_epoch,
        "gnss": store.target_gnss(state),
    }
    result = client.location_stage(request)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise LocationError(_location_error_code(result, "location_stage_failed"))
    if mark:
        store.mark_staged(runtime_epoch)


def _location_converge(
    args: argparse.Namespace,
    manager: RuntimeManager,
    store: LocationStateStore,
    *,
    rebind_proxy: bool,
) -> dict[str, Any]:
    """Drive the persisted location transaction to a verified steady state."""
    recreated = False
    verify_failures = 0
    repairs = 0
    verified_payload: Optional[dict[str, Any]] = None

    def repair_if_possible() -> bool:
        nonlocal repairs
        if repairs >= 1:
            return False
        repairs += 1
        reconciled = manager.reconcile_bootstrap()
        return bool(
            isinstance(reconciled, dict)
            and reconciled.get("transportReady") is True
            and reconciled.get("controlReady") is True
        )

    for _ in range(12):
        state = store.load()
        if state is None:
            raise LocationError("location_state_missing")
        epoch = _location_epoch(manager)
        client: Optional[DaemonClient] = None
        android: Optional[dict[str, Any]] = None
        if epoch:
            reconciled = manager.reconcile_bootstrap()
            if (
                isinstance(reconciled, dict)
                and reconciled.get("transportReady") is True
                and reconciled.get("controlReady") is True
            ):
                client = daemon(args, manager)
                android = _location_android_status(client)
        action = convergence_action(state, android, epoch)
        step = action.get("step")
        if step == "noop":
            break
        if step == "bootstrap":
            started = manager.start(
                wait=True,
                install_daemon_apk=_location_daemon_apk(args),
                start_colima=manager.should_use_colima(),
                adb_root=False,
                skip_preflight=True,
                recreate=False,
                defer_proxy=True,
            )
            if not isinstance(started, dict) or started.get("ok") is not True:
                raise LocationError("location_runtime_start_failed")
            continue
        if step == "stage":
            if not epoch or client is None:
                raise LocationError("daemon_unreachable")
            try:
                _location_stage(store, client, state, epoch, mark=True)
            except LocationError as failure:
                if failure.code in _LOCATION_REPAIRABLE_CODES and repair_if_possible():
                    continue
                raise
            if action.get("recreate"):
                store.arm_restart()
            continue
        if step == "recreate":
            started = manager.start(
                wait=True,
                install_daemon_apk=_location_daemon_apk(args),
                start_colima=manager.should_use_colima(),
                adb_root=False,
                skip_preflight=True,
                recreate=True,
                defer_proxy=True,
            )
            if not isinstance(started, dict) or started.get("ok") is not True:
                raise LocationError("location_recreate_failed")
            recreated = True
            continue
        if step == "resume":
            store.mark_restarted(str(action["runtimeEpoch"]))
            continue
        if step == "verify":
            if not epoch or client is None:
                raise LocationError("daemon_unreachable")
            if action.get("restage"):
                try:
                    _location_stage(store, client, state, epoch, mark=False)
                except LocationError as failure:
                    if failure.code in _LOCATION_REPAIRABLE_CODES and repair_if_possible():
                        continue
                    raise
                state = store.load()
                if state is None:
                    raise LocationError("location_state_missing")
            digest = store.target_profile(state)["identityDigest"]
            verified = client.location_verify(digest, epoch)
            if (
                isinstance(verified, dict)
                and verified.get("ok") is True
                and verified.get("verified") is True
            ):
                verified_payload = verified
                if action.get("promote"):
                    store.promote(epoch)
                else:
                    store.mark_validated(epoch)
                continue
            if not action.get("promote"):
                # Active refresh failed read-back: escalate once into the pending
                # restore transaction so the identity is restaged and the container
                # epoch rotates exactly once through the same crash-safe path.
                active = state.get("active")
                if not isinstance(active, Mapping):
                    raise LocationError(_location_error_code(verified, "location_identity_unverified"))
                store.reopen_active_transaction()
                continue
            verify_code = _location_error_code(verified, "location_identity_unverified")
            if verify_code in _LOCATION_REPAIRABLE_CODES and repair_if_possible():
                continue
            # A fresh container can outlast one verify budget while the data
            # call comes up after the app-data wipe; allow exactly one retry.
            verify_failures += 1
            if verify_failures < 2:
                continue
            raise LocationError(verify_code)
        raise LocationError("location_phase_invalid")
    else:
        raise LocationError("location_convergence_failed")

    legacy_cleaned = True
    try:
        store.drop_legacy()
    except LocationError:
        legacy_cleaned = False
    proxy_rebind: dict[str, Any] = {"ok": True, "skipped": True}
    if rebind_proxy:
        try:
            rebound = manager.reconcile_proxy_desired()
            proxy_rebind = rebound if isinstance(rebound, dict) else _location_failure(
                "proxy_reconcile_failed"
            )
        except Exception:
            proxy_rebind = _location_failure("proxy_reconcile_failed")
    state = store.load()
    proxy_ok = proxy_rebind.get("ok") is True
    result: dict[str, Any] = {
        "ok": proxy_ok,
        "recreated": recreated,
        "identity": public_summary(state),
        "android": masked_android_status(verified_payload),
        "proxyRebind": proxy_rebind,
    }
    if not proxy_ok:
        result["error"] = _location_error_code(
            proxy_rebind,
            "proxy_reconcile_failed",
        )
    if not legacy_cleaned:
        result["legacyCleanup"] = False
    return result


def cmd_location_list(args: argparse.Namespace) -> int:
    try:
        store = LocationStateStore(args.context.state_root)
        try:
            state = store.load()
        except LocationError:
            state = None
        active = state.get("active") if isinstance(state, Mapping) else None
        result = {
            "ok": True,
            "defaultCountry": DEFAULT_COUNTRY,
            "desiredCountry": state.get("desiredCountry") if isinstance(state, Mapping) else None,
            "activeCountry": active.get("country") if isinstance(active, Mapping) else None,
            "countries": supported_countries(),
        }
    except (CellularError, LocationError) as exc:
        result = _location_failure(exc.code)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_location_status(args: argparse.Namespace) -> int:
    try:
        store = LocationStateStore(args.context.state_root)
        state = store.load()
        host = public_summary(state)
        manager = runtime(args)
        epoch = _location_epoch(manager)
        android: dict[str, Any] = {"ok": False, "error": "runtime_not_running"}
        if epoch:
            try:
                reconciled = manager.reconcile_bootstrap()
                if (
                    reconciled.get("transportReady") is not True
                    or reconciled.get("controlReady") is not True
                ):
                    android = {
                        "ok": False,
                        "error": _bootstrap_error(reconciled),
                    }
                else:
                    android = masked_android_status(
                        daemon(args, manager).location_status()
                    )
            except Exception:
                android = {"ok": False, "error": "daemon_unreachable"}
        checked = True
        if args.check:
            active = state.get("active") if isinstance(state, Mapping) else None
            checked = bool(
                isinstance(active, Mapping)
                and android.get("ok") is True
                and android.get("state") == "active"
                and android.get("profileDigest") == active.get("profileDigest")
                and epoch
                and android.get("runtimeEpoch") == epoch
            )
        result = {"ok": bool(checked), "host": host, "android": android}
    except (CellularError, LocationError, InstanceError) as exc:
        result = _location_failure(exc.code)
    except Exception:
        result = _location_failure("location_status_failed")
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_location_set(args: argparse.Namespace) -> int:
    try:
        manager = runtime(args)
        store = LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        target = normalize_country(args.country)
        store.ensure(args.context.instance_id, target)
        store.set_desired(target)
        if manager.location_runtime_container_id() is None:
            state = store.load()
            result = {
                "ok": True,
                "pending": True,
                "host": public_summary(state),
                "nextActions": [
                    f"./xenoid --instance {args.context.instance_name} up",
                ],
            }
        else:
            result = _location_converge(args, manager, store, rebind_proxy=True)
    except (CellularError, LocationError, InstanceError) as exc:
        result = _location_failure(exc.code)
    except Exception:
        result = _location_failure("location_convergence_failed")
    print_json(result)
    return 0 if result.get("ok") else 1


def _location_set_coords_result(
    args: argparse.Namespace, manager: RuntimeManager, client: Callable[[], DaemonClient],
) -> dict[str, Any]:
    try:
        store = LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        store.ensure(args.context.instance_id)
        state, changed = store.set_coords(
            args.latitude, args.longitude,
            altitude_m=args.altitude, accuracy_m=args.accuracy,
        )
        published: Any = {"ok": True, "skipped": True, "reason": "location_runtime_stopped"}
        if manager.location_runtime_container_id() is not None:
            coordinates = state["gnss"]["coordinates"]
            guard = store.gnss_request(state)
            published = client().location_set_coords(
                coordinates["latitude"], coordinates["longitude"],
                coordinates["altitudeM"], coordinates["accuracyM"],
                country_code=guard["countryCode"],
                profile_digest=guard["profileDigest"],
            )
        result = {
            "ok": bool(published.get("ok")) if isinstance(published, dict) else False,
            "changed": changed,
            "host": public_summary(state),
            "android": published,
        }
        if not result["ok"]:
            result["error"] = str(published.get("error") or "location_coords_publish_failed") if isinstance(published, dict) else "location_coords_publish_failed"
    except (CellularError, LocationError, InstanceError) as exc:
        result = _location_failure(exc.code)
    except Exception:
        result = _location_failure("location_coords_publish_failed")
    return result


def cmd_location_set_coords(args: argparse.Namespace) -> int:
    manager = runtime(args)
    result = _location_set_coords_result(args, manager, lambda: daemon(args, manager))
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_location_apply(args: argparse.Namespace) -> int:
    """Explicitly converge the persisted Location state."""
    try:
        manager = runtime(args)
        store = LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        default = normalize_country(args.default) if args.default else None
        state, _ = store.ensure(args.context.instance_id, default)
        store.set_desired(str(state["desiredCountry"]))
        result = _location_converge(args, manager, store, rebind_proxy=False)
    except (CellularError, LocationError, InstanceError) as exc:
        result = _location_failure(exc.code)
    except Exception:
        result = _location_failure("location_convergence_failed")
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_cellular_status(args: argparse.Namespace) -> int:
    """Low-level radio smoke view: daemon location state plus radio properties."""
    try:
        manager = runtime(args)
        store = LocationStateStore(args.context.state_root)
        try:
            host = public_summary(store.load())
        except LocationError:
            host = {"state": "invalid"}
        client = bootstrap_client(args)
        location = masked_android_status(client.location_status())
        props: dict[str, str] = {}
        for name in (
            "persist.xenoid.radio.profile_digest",
            "persist.xenoid.radio.lte_band",
            "persist.xenoid.radio.lte_bandwidth_khz",
            "gsm.operator.numeric",
            "gsm.sim.state",
            "persist.sys.locale",
            "persist.sys.timezone",
        ):
            out = manager.adb(["shell", "getprop", name])
            props[name] = out.get("stdout", "").strip() if out.get("ok") else ""
        result = {"ok": bool(location.get("ok")), "host": host, "radio": props, "location": location}
    except (CellularError, LocationError, InstanceError) as exc:
        result = _location_failure(exc.code)
    except Exception:
        result = _location_failure("cellular_status_failed")
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_root_status(args: argparse.Namespace) -> int:
    result = transport_client(args).root_status()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_root_exec(args: argparse.Namespace) -> int:
    result = bootstrap_client(args).root_exec(" ".join(args.command))
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_frida_fetch(args: argparse.Namespace) -> int:
    result = runtime(args).fetch_frida(version=args.version, arch=args.arch, out_dir=args.out_dir)
    print_json(result)
    return 0 if result.get("ok") else 1

def cmd_frida_install(args: argparse.Namespace) -> int:
    result = runtime(args).install_frida(
        version=args.version,
        arch=args.arch,
        out_dir=args.out_dir,
        remote_path=args.remote_path,
    )
    print_json(result)
    return 0 if result.get("ok") else 1



def cmd_frida_deploy_scripts(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_frida_scripts(args.scripts_dir, args.remote_dir)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_frida_load_script(args: argparse.Namespace) -> int:
    result = runtime(args).load_frida_script(args.package, args.script, spawn=args.spawn, oneshot=args.oneshot)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_frida_deploy(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_frida(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_frida_start(args: argparse.Namespace) -> int:
    random_port = bool(getattr(args, "random_port", False))
    if args.port is not None and random_port:
        return _emit_research_result(
            args,
            ResearchError(
                "frida_port_conflict",
                "specify either --port or --random-port, not both",
                schema=FRIDA_SESSION_SCHEMA,
            ).as_dict(),
        )
    result = _research(args, mutate=True).frida_session_start(
        opt_in=True,
        port=args.port,
        random_port=random_port,
        host_forward=bool(getattr(args, "host_forward", True)),
    )
    return _emit_research_result(args, result)


def cmd_frida_stop(args: argparse.Namespace) -> int:
    result = _frida_stop_with_research(
        _research(args, mutate=True),
        restart=bool(getattr(args, "restart", False)),
    )
    return _emit_research_result(args, result)

def cmd_frida_status(args: argparse.Namespace) -> int:
    result = transport_client(args).frida_status()
    print_json(result)
    return 0 if result.get("ok", False) else 1



def cmd_profile_deploy_helper(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_profile_helper(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_profile_helper_status(args: argparse.Namespace) -> int:
    result = transport_client(args).profile_helper_status()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_profile_helper_env(args: argparse.Namespace) -> int:
    result = transport_client(args).profile_helper_env()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_profile_helper_dump(args: argparse.Namespace) -> int:
    result = transport_client(args).profile_helper_dump()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_device_collect(args: argparse.Namespace) -> int:
    result = transport_client(args).collect_fingerprint()
    if args.out and result.get("ok", True):
        write_json_file(args.out, result)
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_device_apply(args: argparse.Namespace) -> int:
    profile = read_json_file(args.profile)
    manager = runtime(args)
    client = daemon(args, manager)
    keep_existing = args.keep_unique and not args.instance_identity
    legacy_keep = keep_existing and DeviceIdentityStore(args.context).load() is None
    requested = (
        validate_instance_profile(client, profile) if legacy_keep else stage_instance_profile_apply(
            args.context, manager, client, profile,
            rotate_stable=not args.keep_unique and not args.instance_identity,
        )
    )
    if requested.get("ok") is not True:
        print_json(requested)
        return 1
    bootstrap = manager.reconcile_bootstrap()
    if (
        not isinstance(bootstrap, dict)
        or bootstrap.get("transportReady") is not True
        or bootstrap.get("controlReady") is not True
    ):
        code = _bootstrap_error(bootstrap)
        result: dict[str, Any] = {
            "ok": False,
            "error": code,
            "bootstrap": bootstrap,
        }
    elif legacy_keep:
        result = client.apply_fingerprint(profile, regenerate_unique=False)
    else:
        result = converge_instance_identity(args.context, manager, client, profile)
        if result.get("ok") is True:
            result["rotated"] = requested["rotated"]
            result["adopted"] = requested["adopted"]
    if args.generate_frida:
        result = {
            "daemon": result,
            "fridaProfile": manager.generate_profile_frida(
                args.profile,
                args.frida_out,
                True,
            ),
        }
        result["ok"] = bool(
            result["daemon"].get("ok")
            and result["fridaProfile"].get("ok")
        )
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_device_generate_service_frida(args: argparse.Namespace) -> int:
    result = runtime(args).generate_service_frida(args.profile, args.out, args.keep_unique)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_device_generate_frida(args: argparse.Namespace) -> int:
    result = runtime(args).generate_profile_frida(args.profile, args.out, args.keep_unique)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_device_set(args: argparse.Namespace) -> int:
    value: Any = args.value
    key = identity_field_key(args.field)
    if key is not None:
        validate_identity_value(key, value)
    result = bootstrap_client(args).set_fingerprint_field(args.field, value)
    if key is not None and result.get("ok") is True:
        state = DeviceIdentityStore(args.context).update_field(args.field, value)
        result = {
            "ok": True,
            "daemon": result,
            "identity": public_identity_state(state),
        }
    print_json(result)
    return 0 if result.get("ok", False) else 1


_KEYBOX_SAFE_PUBLIC_ERRORS = frozenset({
    "attestation_self_test_failed",
    "clear_failed",
    "daemon_busy",
    "daemon_response_invalid",
    "daemon_unauthorized",
    "daemon_unreachable",
    "daemon_token_unavailable",
    "daemon_transport_timeout",
    "daemon_transport_unavailable",
    "bootstrap_timeout",
    "rootd_unauthorized",
    "rootd_command_timeout",
    "rootd_unavailable",
    "rootd_resource_conflict",
    "invalid_keybox",
    "invalid_request",
    "invalid_stage",
    "key_migration_unavailable",
    "keybox_daemon_unavailable",
    "keybox_file_changed",
    "keybox_file_invalid",
    "keybox_request_failed",
    "keybox_set_failed",
    "keybox_upload_failed",
    "method_not_allowed",
    "native_rejected",
    "native_unavailable",
    "response_too_large",
    "state_persist_failed",
    "unsupported_keybox",
})


def _public_keybox_result(value: Any, *, check: bool = False) -> dict[str, Any]:
    if isinstance(value, dict) and value.get("ok") is False:
        error = value.get("error")
        return {
            "ok": False,
            "error": (
                error
                if isinstance(error, str) and error in _KEYBOX_SAFE_PUBLIC_ERRORS
                else "keybox_request_failed"
            ),
        }

    return _keybox_public_response(value, check=check)


def _emit_keybox_result(value: Any, *, check: bool = False) -> int:
    result = _public_keybox_result(value, check=check)
    print_json(result)
    return 0 if result["ok"] is True else 1


def _keybox_mutation_client(
    args: argparse.Namespace,
) -> tuple[Optional[RuntimeManager], Optional[DaemonClient], Optional[str]]:
    try:
        manager = runtime(args)
        reconciled = manager.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            return None, None, _bootstrap_error(
                reconciled,
                "keybox_daemon_unavailable",
            )
        return manager, daemon(args, manager), None
    except InstanceError as exc:
        return None, None, exc.code
    except Exception:
        return None, None, "keybox_daemon_unavailable"


def cmd_device_keybox_set(args: argparse.Namespace) -> int:
    try:
        with _validated_keybox_source(args.file) as validated:
            stream, size, digest, validated_state = validated
            manager, client, bootstrap_error = _keybox_mutation_client(args)
            if manager is None or client is None:
                return _emit_keybox_result(
                    {
                        "ok": False,
                        "error": bootstrap_error or "keybox_daemon_unavailable",
                    }
                )

            try:
                current = os.fstat(stream.fileno())
            except OSError as exc:
                raise _KeyboxFileError("keybox_file_changed") from exc
            if (
                not _private_keybox_file(current)
                or not _same_keybox_file(validated_state, current)
            ):
                raise _KeyboxFileError("keybox_file_changed")

            staging_path: Optional[str] = None
            try:
                try:
                    staged = manager.stage_keybox_source(stream, size)
                except Exception:
                    staged = {"ok": False}
                if not isinstance(staged, dict) or staged.get("ok") is not True:
                    return _emit_keybox_result(
                        {"ok": False, "error": "keybox_upload_failed"}
                    )
                candidate = staged.get("stagingPath")
                if not isinstance(candidate, str):
                    return _emit_keybox_result(
                        {"ok": False, "error": "keybox_upload_failed"}
                    )
                staging_path = candidate
                try:
                    result = client.keybox_source(staging_path, size, digest)
                except Exception:
                    result = {"ok": False, "error": "keybox_set_failed"}
                return _emit_keybox_result(result)
            finally:
                if staging_path is not None:
                    try:
                        manager.cleanup_keybox_staging(staging_path)
                    except Exception:
                        pass
    except _KeyboxFileError as exc:
        return _emit_keybox_result({"ok": False, "error": exc.code})


def cmd_device_keybox_status(args: argparse.Namespace) -> int:
    check = getattr(args, "check", False)
    try:
        if check:
            result = daemon(args).keybox_status(check=True)
        else:
            _, client, bootstrap_error = _keybox_mutation_client(args)
            result = client.keybox_status() if client is not None else {
                "ok": False,
                "error": bootstrap_error or "keybox_daemon_unavailable",
            }
    except InstanceError as exc:
        result = {"ok": False, "error": exc.code}
    except Exception:
        result = {"ok": False, "error": "keybox_daemon_unavailable"}
    return _emit_keybox_result(result, check=check)


def cmd_device_keybox_clear(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _keybox_mutation_client(args)
    if client is None:
        return _emit_keybox_result(
            {
                "ok": False,
                "error": bootstrap_error or "keybox_daemon_unavailable",
            }
        )
    try:
        result = client.keybox_clear()
    except Exception:
        result = {"ok": False, "error": "keybox_request_failed"}
    return _emit_keybox_result(result)


def _regeneration_phase_at_least(
    state: Mapping[str, Any],
    phase: str,
) -> bool:
    return REGENERATION_PHASES.index(str(state["phase"])) >= REGENERATION_PHASES.index(phase)


def _regeneration_result(
    state: Mapping[str, Any],
    *,
    ok: bool,
    error: Optional[str] = None,
    **details: Any,
) -> dict[str, Any]:
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": ok,
        "transactionId": state.get("transactionId"),
        "phase": state.get("phase"),
        **({} if error is None else {"error": error}),
        **details,
    }


def _regeneration_shell_read(manager: RuntimeManager, command: str) -> str:
    result = manager.docker_exec(["sh", "-c", command], timeout=10)
    if result.get("ok") is not True:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "runtime identity surface is unreadable for regeneration verification",
        )
    return str(result.get("stdout", "")).strip()


def _generate_bluetooth_address(before: str) -> str:
    while True:
        candidate = "F4:F5:E8:" + ":".join(f"{octet:02X}" for octet in secrets.token_bytes(3))
        if candidate != before:
            return candidate

def _generate_device_name(before: str) -> str:
    while True:
        candidate = "Pixel 6 Pro " + secrets.token_hex(3).upper()
        if candidate != before:
            return candidate


def _generate_hostname(before: str) -> str:
    while True:
        candidate = "android-" + secrets.token_hex(6)
        if candidate != before:
            return candidate


def _verify_regeneration_target_state(
    manager: RuntimeManager,
    identity_store: DeviceIdentityStore,
    state: Mapping[str, Any],
) -> dict[str, Any]:
    """Fail-closed live read-back of every regenerated factor."""
    before = state["before"]
    target = state["target"]
    identity = identity_store.load()
    if (
        identity is None
        or stable_identity_digest(identity["stable"]) != target["stableDigest"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "stable identity does not match the regeneration target",
        )
    stable = identity["stable"]
    live = {
        "android_id": _regeneration_shell_read(manager, "settings get secure android_id"),
        "serial": _regeneration_shell_read(manager, "getprop ro.serialno"),
        "boot_serial": _regeneration_shell_read(manager, "getprop ro.boot.serialno"),
        "imei": _regeneration_shell_read(manager, "getprop persist.xenoid.radio.imei"),
        "imeisv": _regeneration_shell_read(manager, "getprop persist.xenoid.radio.imeisv"),
        "boot_id": _regeneration_shell_read(
            manager, "cat /proc/sys/kernel/random/boot_id"
        ),
        "device_name": _regeneration_shell_read(manager, "settings get global device_name"),
        "bluetooth": _regeneration_shell_read(manager, "settings get secure bluetooth_address"),
        "hostname": _regeneration_shell_read(manager, "getprop net.hostname"),
        "statfs_fsid": _regeneration_shell_read(
            manager, "cat /data/local/tmp/xenoid-profile/statfs_fsid 2>/dev/null || true"
        ),
        "drm_device_unique_id": _regeneration_shell_read(
            manager, "cat /data/local/tmp/xenoid-profile/drm_device_unique_id 2>/dev/null || true"
        ),
        "ssaid_present": _regeneration_shell_read(
            manager, "test -f /data/system/users/0/settings_ssaid.xml && echo 1 || echo 0"
        ),
    }
    statfs_status = manager.shared_protection_status().get("statfsFsid")
    if (
        not isinstance(statfs_status, Mapping)
        or statfs_status.get("ok") is not True
        or statfs_status.get("running") is not True
        or statfs_status.get("published") is not True
        or statfs_status.get("staged") != target["statfsFsid"]
        or statfs_status.get("kernel") != target["statfsFsid"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "kernel statfs FSID diverges from the regeneration target",
        )
    expected = {
        "android_id": stable["androidId"],
        "serial": stable["serial"],
        "boot_serial": stable["serial"],
        "imei": stable["imei"],
        "imeisv": stable["imeisv"],
        "boot_id": target["bootId"],
        "device_name": target["deviceName"],
        "bluetooth": target["bluetoothAddress"],
        "hostname": target["hostname"],
        "statfs_fsid": target["statfsFsid"],
        "drm_device_unique_id": target["drmDeviceUniqueId"],
    }
    diverged = [key for key, value in expected.items() if live[key] != value]
    if diverged:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "regenerated identity diverges from its fixed target: " + ", ".join(sorted(diverged)),
        )
    if live["ssaid_present"] not in {"0", "1"}:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "per-app SSAID state is unreadable after regeneration",
        )
    snapshot = manager.regeneration_snapshot()
    if (
        snapshot.get("containerId") != state["before"]["containerId"]
        or snapshot.get("containerEpoch") != state["before"]["containerEpoch"]
        or snapshot.get("imageId") != state["before"]["imageId"]
        or snapshot.get("imageInputSha256")
        != state["before"]["imageInputSha256"]
        or snapshot.get("imageBootInputSha256")
        != state["before"]["imageBootInputSha256"]
    ):
        raise IdentityError(
            "device_regeneration_container_changed",
            "regeneration runtime no longer matches its journal",
        )
    if snapshot["runtimeEpoch"] == before["runtimeEpoch"]:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "runtime epoch did not change across the soft reboot",
        )
    if (
        snapshot["simEpoch"] != target["simEpoch"]
        or snapshot["locationDigest"] != target["locationProfileDigest"]
        or snapshot["googleBindingDigest"] != target["googleBindingDigest"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "SIM, location, or Google binding state diverges from the fixed target",
        )
    google_identity = _regeneration_google_identity(
        manager,
        state,
        activate=False,
    )
    if google_identity.get("ok") is not True:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "app-visible Google identity diverges from the regenerated target",
        )
    return {"snapshot": snapshot, "googleIdentity": google_identity}


def _regeneration_base_profile(
    manager: RuntimeManager,
    client: Any,
) -> dict[str, Any]:
    """Load the instance's fingerprint profile exactly as identity convergence does."""
    dumped = client.profile_helper_dump()
    raw = dumped.get("stdout") if isinstance(dumped, dict) else None
    profile: Any = None
    if isinstance(raw, str) and 0 < len(raw.encode("utf-8")) <= 256 * 1024:
        try:
            profile = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError):
            profile = None
    if not isinstance(profile, dict) or profile.get("schema") != "dev.xenoid.fingerprint/v1":
        canonical = (
            manager.context.project_root
            / "examples"
            / "fingerprints"
            / "pixel-raven-android13.json"
        )
        try:
            info = canonical.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 256 * 1024:
                raise OSError("canonical device profile is unsafe")
            profile = json.loads(canonical.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise IdentityError(
                "device_profile_required",
                "identity regeneration requires the canonical Raven profile",
            ) from exc
    if not isinstance(profile, dict) or profile.get("schema") != "dev.xenoid.fingerprint/v1":
        raise IdentityError(
            "device_profile_required",
            "identity regeneration requires the canonical Raven profile",
        )
    return profile

def _stage_regeneration_drm(
    manager: RuntimeManager,
    device_unique_id: str,
) -> dict[str, Any]:
    return manager.stage_drm_identity(device_unique_id)


def _rehydrate_regeneration_target(
    manager: RuntimeManager,
    client: Any,
    identity_store: DeviceIdentityStore,
    state: Mapping[str, Any],
) -> dict[str, Any]:
    target = state["target"]
    if _regeneration_phase_at_least(state, "props_committed"):
        identity = identity_store.load()
        if not isinstance(identity, Mapping):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        boot = identity.get("pending") or identity.get("active")
        if not isinstance(boot, Mapping):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        profile = _regeneration_base_profile(manager, client)
        effective = materialize_profile(profile, identity, boot)
        applied = client.apply_fingerprint(effective, regenerate_unique=False)
        if not isinstance(applied, Mapping) or applied.get("ok") is not True:
            return {"ok": False, "error": "device_identity_apply_failed"}
        drm = _stage_regeneration_drm(manager, str(target["drmDeviceUniqueId"]))
        if drm.get("ok") is not True:
            return {"ok": False, "error": "drm_identity_stage_failed"}
        hostname = client.set_fingerprint_field("net.hostname", target["hostname"])
        if not isinstance(hostname, Mapping) or hostname.get("ok") is not True:
            return {"ok": False, "error": "profile_field_apply_failed", "field": "net.hostname"}
        hidden = client.hide_apply()
        if not isinstance(hidden, Mapping) or hidden.get("ok") is not True:
            return {"ok": False, "error": "hide_apply_failed"}
    if _regeneration_phase_at_least(state, "settings_committed"):
        for field, value in (
            ("device_name", target["deviceName"]),
            ("bluetooth_address", target["bluetoothAddress"]),
        ):
            applied = client.set_fingerprint_field(field, value)
            if not isinstance(applied, Mapping) or applied.get("ok") is not True:
                return {"ok": False, "error": "profile_field_apply_failed", "field": field}
    if _regeneration_phase_at_least(state, "storage_identity_committed"):
        fsid = manager.shared_protection_manager().set_statfs_fsid(
            str(target["statfsFsid"])
        )
        if fsid.get("ok") is not True:
            return {
                "ok": False,
                "error": str(fsid.get("error") or "statfs_fsid_param_failed"),
            }
    return {"ok": True}



def _regeneration_google_preflight(
    manager: RuntimeManager,
    transaction_id: str,
    google_identity_mode: str = GOOGLE_IDENTITY_MODE_OFFLINE,
) -> dict[str, Any]:
    """Deterministic host-only Google gate, safe to run before journaling.

    Only local state is consulted: the configured provider, the committed
    runtime binding's compatibility with the current spec, and the derived
    GSF target. Runtime health is proven separately by the verified no-op
    convergence plan and by the post-journal ``reconcile_google`` pass, so
    this preflight never calls a runtime status path that could repair or
    rekey Google identity before the journal owns the fixed targets.
    """
    provider = manager.cfg.google_services_provider
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    if provider == PROVIDER_NONE:
        return {"ok": True, "skipped": True}
    if provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    binding_store = GoogleBindingStore(manager.context, manager.lease)
    try:
        binding = binding_store.load()
        if binding is None or binding.get("state") != "committed":
            raise GoogleServicesError(
                "google_services_runtime_not_ready",
                "Google runtime binding is not committed",
            )
        spec = resolve_google_runtime_spec(
            manager.context,
            manager.cfg,
            "device-regeneration-preflight",
            require_assets=False,
        )
        if not binding_matches(binding, spec):
            raise GoogleServicesError(
                "google_services_new_instance_required",
                "Google runtime binding does not match the configured spec",
            )
        binding_store.regeneration_gsf_android_id(transaction_id)
    except GoogleServicesError as exc:
        return {"ok": False, "error": exc.code}
    return {"ok": True}


def _regeneration_google_identity(
    manager: RuntimeManager,
    state: Mapping[str, Any],
    *,
    activate: bool,
) -> dict[str, Any]:
    if state.get("googleIdentityMode") == GOOGLE_IDENTITY_MODE_ONLINE:
        return _regeneration_online_google_identity(manager, state, activate=activate)
    provider = manager.cfg.google_services_provider
    if provider == PROVIDER_NONE:
        return {
            "ok": True,
            "skipped": True,
            "reason": "google_services_disabled",
        }
    if provider != PROVIDER_MICROG:
        return {
            "ok": False,
            "error": "google_identity_rotation_unsupported",
        }
    try:
        gsf_android_id = GoogleBindingStore(
            manager.context,
            manager.lease,
        ).regeneration_gsf_android_id(str(state["transactionId"]))
    except GoogleServicesError as exc:
        return {"ok": False, "error": exc.code}
    expected_gsf_digest = hashlib.sha256(
        gsf_android_id.encode("ascii")
    ).hexdigest()
    empty_advertising_digest = hashlib.sha256(
        b"00000000-0000-0000-0000-000000000000"
    ).hexdigest()
    client = manager.daemon_client(timeout=30.0)
    before = state["before"]

    def verified(value: Any) -> Optional[dict[str, Any]]:
        if not isinstance(value, dict) or value.get("ok") is not True:
            return None
        advertising_digest = value.get("advertisingIdSha256")
        gsf_digest = value.get("gsfAndroidIdSha256")
        if (
            not isinstance(advertising_digest, str)
            or not isinstance(gsf_digest, str)
            or gsf_digest != expected_gsf_digest
            or advertising_digest == empty_advertising_digest
            or advertising_digest == before["advertisingIdDigest"]
            or gsf_digest == before["gsfAndroidIdDigest"]
        ):
            return None
        return {
            "ok": True,
            "provider": PROVIDER_MICROG,
            "rotated": True,
            "advertisingIdSha256": advertising_digest,
            "gsfAndroidIdSha256": gsf_digest,
        }

    def accepted(value: Any) -> Optional[dict[str, Any]]:
        candidate = verified(value)
        if candidate is None:
            return None
        # Digests alone do not prove durability: a seed that crashed between
        # the provider write and the marker publication reads back matching
        # but is one GMS restart away from reverting, and a stale nonempty
        # marker passes a bare existence check. Accept only on the daemon's
        # strict offlineSeeded proof (marker file hygiene plus marker GSF ==
        # provider GSF); otherwise the caller runs the idempotent activate,
        # which always republishes the marker.
        if value.get("offlineSeeded") is not True:
            return None
        return candidate

    if activate:
        current = client.google_identity_inspect(timeout=60.0)
        current_accepted = accepted(current)
        if current_accepted is not None:
            result = client.google_identity_status(timeout=60.0)
        else:
            result = client.google_identity_activate(gsf_android_id, timeout=60.0)
    else:
        result = client.google_identity_inspect(timeout=60.0)
    final = accepted(result)
    if final is not None:
        return final
    if not isinstance(result, dict) or result.get("ok") is not True:
        return {
            "ok": False,
            "error": str(
                result.get("error") if isinstance(result, dict) else None
                or "google_identity_rotation_failed"
            ),
        }
    return {
        "ok": False,
        "error": "google_identity_rotation_unverified",
    }


def _regeneration_online_google_identity(
    manager: RuntimeManager,
    state: Mapping[str, Any],
    *,
    activate: bool,
) -> dict[str, Any]:
    if manager.cfg.google_services_provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    before = state["before"]
    expected = state.get("observedOnlineGsfDigest", "")
    empty_ad = hashlib.sha256(b"00000000-0000-0000-0000-000000000000").hexdigest()
    client = manager.daemon_client(timeout=30.0)

    def accepted(value: Any) -> Optional[dict[str, Any]]:
        if not isinstance(value, Mapping) or value.get("ok") is not True:
            return None
        gsf = value.get("gsfAndroidIdSha256")
        advertising = value.get("advertisingIdSha256")
        if (
            value.get("offlineSeeded") is not False
            or value.get("gsfAndroidIdPresent") is not True
            or not isinstance(gsf, str)
            or re.fullmatch(r"[0-9a-f]{64}", gsf) is None
            or gsf == before["gsfAndroidIdDigest"]
            or expected and gsf != expected
            or not isinstance(advertising, str)
            or re.fullmatch(r"[0-9a-f]{64}", advertising) is None
            or advertising in {empty_ad, before["advertisingIdDigest"]}
        ):
            return None
        return {
            "ok": True,
            "provider": PROVIDER_MICROG,
            "rotated": True,
            "googleIdentityMode": "provider-managed",
            "advertisingIdSha256": advertising,
            "gsfAndroidIdSha256": gsf,
        }

    # A lost reply is adopted only after a journal-owned request. Rebinding may
    # heal the opaque GAID, but must never reset a committed server GSF identity.
    if expected and state.get("onlineCheckinRequested") is True:
        current = client.google_identity_status(timeout=30.0) if activate else client.google_identity_inspect(timeout=30.0)
        result = accepted(current)
        if result is not None:
            return result
    if not activate or expected:
        return {"ok": False, "error": "google_online_checkin_failed"}
    result = manager.activate_google_online_checkin(
        previous_gsf_sha256=str(before["gsfAndroidIdDigest"]),
        previous_advertising_sha256=str(before["advertisingIdDigest"]),
        timeout_sec=60.0,
    )
    verified = accepted(result)
    return verified or {"ok": False, "error": "google_online_checkin_failed"}



def _regeneration_plan_is_runtime_only(plan: ConvergencePlan) -> bool:
    """A fresh regeneration may inspect/accept, but must not converge state."""
    return (
        plan.resolution == "complete"
        and plan.image_action == "reuse-selected"
        and plan.runtime_action == "reuse"
        and plan.boot_seed_action == "none"
        and plan.daemon_action == "reuse"
        and not plan.deploy_components
        and plan.identity_action == "reuse"
        and plan.location_action == "reuse"
        and plan.proxy_action == "reuse"
        and plan.keybox_action == "reuse"
        and plan.camera_action == "reuse"
        and plan.google_action == "reuse"
        and plan.protection_action == "reuse"
    )


def _regeneration_runtime_preflight(manager: RuntimeManager) -> dict[str, Any]:
    """Prove the checkout and live runtime are converged before journaling.

    Strictly observational: the only executor call is a dry-run inspection,
    and acceptance is the verified runtime-only no-op plan itself. The plan
    is never executed — there is no accept run and no auto follow-up, so a
    fresh regeneration cannot mutate runtime, journal, or identity state
    before ``RegenerationJournal.prepare`` owns the fixed targets.
    """
    executor = ConvergenceExecutor(manager)
    inspected = executor.run(skip_build=True, dry_run=True)
    raw_plan = inspected.get("plan") if isinstance(inspected, Mapping) else None
    try:
        plan = (
            ConvergencePlan.from_dict(raw_plan)
            if isinstance(raw_plan, Mapping)
            else None
        )
    except Exception:
        plan = None
    if (
        not isinstance(inspected, dict)
        or inspected.get("ok") is not True
        or inspected.get("dryRun") is not True
        or plan is None
        or inspected.get("initialPlanDigest") != plan.plan_digest
        or not _regeneration_plan_is_runtime_only(plan)
    ):
        return {
            "ok": False,
            "error": "device_regeneration_runtime_not_converged",
            "convergence": inspected,
        }
    return {"ok": True, "convergence": inspected}


def _regeneration_preflight_failure(
    error: str,
    **details: Any,
) -> dict[str, Any]:
    """Canonical v3 failure before any journal exists.

    ``phase`` is the external ``preflight`` marker, never a journal phase:
    no transaction was prepared, so nothing can be resumed.
    """
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "resumed": False,
        "phase": "preflight",
        "runtimeOnly": True,
        "containerRecreated": False,
        "error": error,
        **details,
    }


def _regeneration_exception_result(context: Any, exc: Exception) -> dict[str, Any]:
    """Canonical v3 failure envelope for an interrupted execution.

    When a journal exists its transaction and live phase identify the
    resumable attempt; before journaling the failure is a preflight-class
    result with ``resumed`` false. Raw target values stay journal-private
    either way.
    """
    result: dict[str, Any] = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "runtimeOnly": True,
        "containerRecreated": False,
        "error": getattr(exc, "code", "device_regeneration_state_invalid"),
    }
    try:
        state = RegenerationJournal(context).load()
    except IdentityError:
        state = None
    if state is None:
        result["resumed"] = False
        result["phase"] = "preflight"
    else:
        result["resumed"] = True
        result["transactionId"] = state["transactionId"]
        result["phase"] = state["phase"]
    return result


def _regeneration_google_runtime_postcondition(
    manager: RuntimeManager,
    google_identity_mode: str = GOOGLE_IDENTITY_MODE_OFFLINE,
) -> dict[str, Any]:
    """Require a ready runtime in the journal-selected Google identity mode."""
    google_runtime = manager.reconcile_google("reuse")
    if not isinstance(google_runtime, dict) or google_runtime.get("ok") is not True:
        return {
            "ok": False,
            "error": str(
                google_runtime.get("error")
                if isinstance(google_runtime, Mapping)
                else None
            )
            or "google_services_runtime_not_ready",
            "googleRuntime": google_runtime,
        }
    expected_mode = (
        "provider-managed"
        if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE
        else "offline-seeded"
    )
    if (
        manager.cfg.google_services_provider == PROVIDER_MICROG
        and google_runtime.get("googleIdentityMode") != expected_mode
    ):
        return {
            "ok": False,
            "error": "google_online_checkin_failed" if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE else "google_identity_not_offline_seeded",
            "googleRuntime": google_runtime,
        }
    return {"ok": True, "googleRuntime": google_runtime}

def _regeneration_dry_run_result(
    state: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    phase = str(state["phase"]) if state is not None else None
    completed = REGENERATION_PHASES.index(phase) if phase is not None else -1
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": True,
        "dryRun": True,
        "resumed": state is not None,
        "phase": phase,
        "runtimeOnly": True,
        "containerRecreated": False,
        "actions": list(REGENERATION_PHASES[completed + 1 :]),
    }


def _regeneration_success_result(
    state: Mapping[str, Any],
    *,
    resumed: bool,
    cleaned: bool = False,
    google_identity: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    regeneration = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "transactionId": state["transactionId"],
        "resumed": resumed,
        "phase": "committed",
        "runtimeOnly": True,
        "containerRecreated": False,
        **({"cleaned": True} if cleaned else {}),
        **(
            {"googleIdentity": dict(google_identity)}
            if isinstance(google_identity, Mapping)
            else {}
        ),
    }
    return {**regeneration, "ok": True, "regeneration": regeneration}


def _execute_device_regeneration(args: argparse.Namespace) -> dict[str, Any]:
    try:
        return _execute_device_regeneration_locked(args)
    finally:
        # Even interruption after GmsCore's mutation preserves the journal and
        # quarantines egress until this transaction re-establishes its network.
        state = RegenerationJournal(args.context).load()
        if state is not None and state.get("googleIdentityMode") == GOOGLE_IDENTITY_MODE_ONLINE:
            quarantined = runtime(args).quarantine_proxy_for_lifecycle()
            if quarantined.get("ok") is not True:
                raise IdentityError("proxy_quarantine_failed", "online regeneration egress could not be quarantined")


def _execute_device_regeneration_locked(args: argparse.Namespace) -> dict[str, Any]:
    context = args.context
    identity_store = DeviceIdentityStore(context)
    journal = RegenerationJournal(context)
    manager = runtime(args)
    state = journal.load()
    resumed = state is not None
    operation_id = getattr(args, "operation_id", None)
    if operation_id is not None and (
        not isinstance(operation_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", operation_id) is None
        or (state is not None and state["transactionId"] != operation_id)
    ):
        raise IdentityError("device_regeneration_state_invalid", "invalid pinned regeneration transaction")
    requested_mode = getattr(args, "google_identity_mode", None)
    google_identity_mode = (
        state.get("googleIdentityMode", GOOGLE_IDENTITY_MODE_OFFLINE)
        if state is not None
        else requested_mode or GOOGLE_IDENTITY_MODE_OFFLINE
    )
    if google_identity_mode not in GOOGLE_IDENTITY_MODES or (
        state is not None and requested_mode is not None and requested_mode != google_identity_mode
    ):
        raise IdentityError("device_regeneration_mode_mismatch", "Google identity mode differs from the pending regeneration")
    if state is not None:
        engine = manager.ensure_engine_started()
        if engine.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(engine.get("error") or "engine_unavailable"),
                engine=engine,
            )
        pinned = state["before"]
        # An engine/VM reboot unloads the kmod and eBPF; restore the exact
        # journal-pinned protection deployment while no runtime is active,
        # before starting the pinned container. A checkout change during the
        # pending transaction fails closed as inputs-changed.
        protection = manager.maintain_shared_protection(
            expected_digest=str(pinned["protectionExpectedDigest"])
        )
        if protection.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    protection.get("error") or "shared_protection_not_ready"
                ),
                protection=protection,
            )
        resumed_runtime = manager.ensure_regeneration_runtime(
            str(pinned["containerId"]),
            str(pinned["containerEpoch"]),
            str(pinned["imageId"]),
            str(pinned["imageInputSha256"]),
            str(pinned["imageBootInputSha256"]),
        )
        if resumed_runtime.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    resumed_runtime.get("error")
                    or "device_regeneration_runtime_unavailable"
                ),
                runtime=resumed_runtime,
            )
        # A stopped container restarts without rootd or any reconciled
        # control-plane component; re-provision before rehydration calls
        # reach them, then re-run the single-user guard before mutating.
        bootstrap = manager.reconcile_bootstrap()
        if bootstrap.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    bootstrap.get("error") or "bootstrap_reconcile_failed"
                ),
                bootstrap=bootstrap,
            )
        manager.assert_regeneration_single_user()
    if state is None:
        identity = identity_store.load()
        transaction_id = operation_id or secrets.token_hex(16)
        # Deterministic host-only gates run before anything can mutate: the
        # Google provider/binding preflight reads only local state, and the
        # runtime preflight accepts only a verified no-op dry-run plan.
        google_preflight = _regeneration_google_preflight(manager, transaction_id, google_identity_mode)
        if google_preflight.get("ok") is not True:
            return _regeneration_preflight_failure(
                str(
                    google_preflight.get("error")
                    or "google_identity_rotation_unsupported"
                ),
            )
        runtime_preflight = _regeneration_runtime_preflight(manager)
        if runtime_preflight.get("ok") is not True:
            return _regeneration_preflight_failure(
                str(
                    runtime_preflight.get("error")
                    or "device_regeneration_runtime_not_converged"
                ),
                convergence=runtime_preflight.get("convergence"),
            )
        if identity is None:
            # Structural invariant: a verified no-op preflight means the
            # identity component is converged, hence initialized. Never
            # create identity state outside the journal transaction.
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity must be initialized before regeneration",
            )
        before = manager.regeneration_snapshot()
        sim_epoch = secrets.token_hex(16)
        while sim_epoch == before["simEpoch"]:
            sim_epoch = secrets.token_hex(16)
        statfs_fsid = secrets.token_hex(8)
        while statfs_fsid == before["statfsFsid"] or int(statfs_fsid, 16) == 0:
            statfs_fsid = secrets.token_hex(8)
        drm_id = secrets.token_hex(16)
        while drm_id == before["drmDeviceUniqueId"]:
            drm_id = secrets.token_hex(16)
        location_target = LocationStateStore(
            context.state_root, manager.cfg.network_dns_servers
        ).regeneration_target(sim_epoch)
        stable_target = generate_stable_target(identity["stable"])
        target = {
            "stableDigest": stable_identity_digest(stable_target),
            "stable": stable_target,
            "simEpoch": sim_epoch,
            "locationProfileDigest": location_target["profileDigest"],
            "bootId": generate_boot_id(),
            "statfsFsid": statfs_fsid,
            "bluetoothAddress": _generate_bluetooth_address(before["bluetoothAddress"]),
            "deviceName": _generate_device_name(before["deviceName"]),
            "hostname": _generate_hostname(before["hostname"]),
            "googleBindingDigest": before["googleBindingDigest"],
            "drmDeviceUniqueId": drm_id,
        }
        # The journal owns every fixed target before any identity store
        state = journal.prepare(transaction_id, before, target, google_identity_mode=google_identity_mode)
    else:
        pending = identity_store.load()
        pending_stable = (
            pending.get("pendingStable") if isinstance(pending, Mapping) else None
        )
        mismatch = (
            isinstance(pending_stable, Mapping)
            and (
                pending_stable.get("transactionId") != state["transactionId"]
                or pending_stable.get("digest") != state["target"]["stableDigest"]
            )
        )
        if (
            mismatch and state["phase"] != "prepared"
            or not isinstance(pending_stable, Mapping)
            and state["phase"] not in {"prepared", "committed"}
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "regeneration journal and stable target disagree",
            )
    client = manager.daemon_client(timeout=30.0)
    if resumed:
        rehydrated = _rehydrate_regeneration_target(
            manager,
            client,
            identity_store,
            state,
        )
        if rehydrated.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    rehydrated.get("error")
                    or "device_regeneration_rehydrate_failed"
                ),
                rehydrate=rehydrated,
            )

    if state["phase"] == "committed":
        current_identity = identity_store.load()
        if (
            current_identity is None
            or stable_identity_digest(current_identity["stable"])
            != state["target"]["stableDigest"]
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "committed regeneration stable identity does not match target",
            )
        # The committed marker is only a crash-resume hint: re-prove the live
        # surfaces and the Google postconditions before clearing anything.
        google_identity = _regeneration_google_identity(
            manager,
            state,
            activate=False,
        )
        if google_identity.get("ok") is not True:
            # A seed that crashed before marker publication reads back
            # matching but unseeded; one idempotent activate completes it.
            google_identity = _regeneration_google_identity(
                manager,
                state,
                activate=True,
            )
        if google_identity.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    google_identity.get("error")
                    or "google_identity_rotation_unverified"
                ),
                googleIdentity=google_identity,
            )
        verified_committed = _verify_regeneration_target_state(
            manager,
            identity_store,
            state,
        )
        google_identity = verified_committed["googleIdentity"]
        google_runtime = _regeneration_google_runtime_postcondition(manager, google_identity_mode)
        if google_runtime.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    google_runtime.get("error")
                    or "google_services_runtime_not_ready"
                ),
                googleIdentity=google_identity,
                googleRuntime=google_runtime.get("googleRuntime"),
            )
        SnapshotStore.record_clone_identity_commit(manager, state["transactionId"])
        if isinstance(pending_stable, Mapping):
            identity_store.clear_regeneration_stable(state["transactionId"])
        manager.clear_regeneration_restart_receipt(str(state["transactionId"]))
        journal.clear()
        return _regeneration_success_result(
            state,
            resumed=True,
            cleaned=True,
            google_identity=google_identity,
        )
    if not _regeneration_phase_at_least(state, "staged"):
        staged_identity = identity_store.load()
        if not isinstance(staged_identity, Mapping):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity disappeared during regeneration",
            )
        staged_pending = staged_identity.get("pendingStable")
        if (
            isinstance(staged_pending, Mapping)
            and staged_pending.get("transactionId") != state["transactionId"]
        ):
            # Legacy v1/v2 delete-and-rerun recovery is now journal-owned:
            # the new transaction's fixed targets exist before the orphan
            # marker is cleared. The live stable must still equal the
            # journal's observed before digest, binding cleanup to this attempt.
            if (
                stable_identity_digest(staged_identity["stable"])
                != state["before"]["stableDigest"]
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "orphaned stable target does not match regeneration before-state",
                )
            identity_store.recover_orphaned_regeneration_stable()
            staged_identity = identity_store.load()
            staged_pending = (
                staged_identity.get("pendingStable")
                if isinstance(staged_identity, Mapping)
                else None
            )
        if not isinstance(staged_pending, Mapping):
            # Crash between journal prepare and store staging: re-stage the
            # exact journal-fixed target; the call is idempotent.
            staged_identity = identity_store.prepare_regeneration_stable(
                str(state["transactionId"]),
                state["target"]["stable"],
            )
            staged_pending = staged_identity.get("pendingStable")
        if (
            not isinstance(staged_pending, Mapping)
            or staged_pending.get("transactionId") != state["transactionId"]
            or staged_pending.get("digest") != state["target"]["stableDigest"]
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "stable regeneration target was not persisted",
            )
        identity_store.stage_regeneration_boot(str(state["target"]["bootId"]))
        committed_identity = identity_store.commit_regeneration_stable(
            str(state["transactionId"])
        )
        if stable_identity_digest(committed_identity["stable"]) != state["target"]["stableDigest"]:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "stable identity did not reach its fixed target",
            )
        state = journal.advance("staged")
    identity = identity_store.load()
    stable = identity.get("stable") if isinstance(identity, Mapping) else None
    pending_boot = identity.get("pending") if isinstance(identity, Mapping) else None
    active_boot = identity.get("active") if isinstance(identity, Mapping) else None
    active_boot_matches = (
        isinstance(active_boot, Mapping)
        and active_boot.get("bootId") == state["target"]["bootId"]
    )
    pending_boot_matches = (
        isinstance(pending_boot, Mapping)
        and pending_boot.get("bootId") == state["target"]["bootId"]
    )
    boot_matches = (
        active_boot_matches
        if _regeneration_phase_at_least(state, "soft_rebooted")
        else pending_boot_matches or active_boot_matches
    )
    if (
        not isinstance(stable, Mapping)
        or stable_identity_digest(stable) != state["target"]["stableDigest"]
        or not boot_matches
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "staged identity does not match the fixed target",
        )
    if not _regeneration_phase_at_least(state, "props_committed"):
        profile = _regeneration_base_profile(manager, client)
        effective = materialize_profile(profile, identity, pending_boot)
        applied = client.apply_fingerprint(effective, regenerate_unique=False)
        if not isinstance(applied, dict) or applied.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    applied.get("error") if isinstance(applied, dict) else None
                    or "device_identity_apply_failed"
                ),
            )
        staged_drm = _stage_regeneration_drm(
            manager,
            str(state["target"]["drmDeviceUniqueId"]),
        )
        if staged_drm.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error="drm_identity_stage_failed",
            )
        hostname = client.set_fingerprint_field(
            "net.hostname", state["target"]["hostname"]
        )
        if not isinstance(hostname, dict) or hostname.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error="profile_field_apply_failed",
                field="net.hostname",
            )
        hidden = client.hide_apply()
        if not isinstance(hidden, dict) or hidden.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(hidden.get("error") if isinstance(hidden, dict) else None
                          or "hide_apply_failed"),
            )
        state = journal.advance("props_committed")
    if not _regeneration_phase_at_least(state, "settings_committed"):
        for field, value in (
            ("device_name", state["target"]["deviceName"]),
            ("bluetooth_address", state["target"]["bluetoothAddress"]),
        ):
            applied = client.set_fingerprint_field(field, value)
            if not isinstance(applied, dict) or applied.get("ok") is not True:
                return _regeneration_result(
                    state,
                    ok=False,
                    error="profile_field_apply_failed",
                    field=field,
                )
        state = journal.advance("settings_committed")
    if not _regeneration_phase_at_least(state, "radio_committed"):
        location_store = LocationStateStore(context.state_root, manager.cfg.network_dns_servers)
        location_state = location_store.rotate_sim_identity(
            sim_epoch=str(state["target"]["simEpoch"]),
            expected_epoch=str(state["before"]["simEpoch"]),
            expected_profile_digest=str(
                state["target"]["locationProfileDigest"]
            ),
        )
        epoch = manager._daemon_runtime_epoch()
        if epoch is None:
            return _regeneration_result(state, ok=False, error="device_runtime_not_running")
        pending_location = location_state.get("pending")
        if (
            isinstance(pending_location, Mapping)
            and pending_location.get("phase") == "armed"
            and pending_location.get("stagedRuntimeEpoch") != epoch
        ):
            # Retry after a crash between arm_restart and the journal advance
            # where the daemon also restarted (START_STICKY): the arm proof is
            # stale, so rewind and re-stage against the live daemon.
            location_state = location_store.restage(epoch)
        _location_stage(location_store, client, location_state, epoch, mark=True)
        location_store.arm_restart()
        state = journal.advance("radio_committed")
    if not _regeneration_phase_at_least(state, "storage_identity_committed"):
        fsid = manager.shared_protection_manager().set_statfs_fsid(
            str(state["target"]["statfsFsid"])
        )
        if fsid.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(fsid.get("error") or "statfs_fsid_param_failed"),
            )
        state = journal.advance("storage_identity_committed")
    if not _regeneration_phase_at_least(state, "soft_rebooted"):
        location_store = LocationStateStore(context.state_root)
        location_state = location_store.load()
        if not isinstance(location_state, Mapping):
            raise LocationError("location_state_missing")
        active = location_state.get("active")
        pending_location = location_state.get("pending")
        already_promoted = (
            isinstance(active, Mapping)
            and str(active.get("profileDigest"))
            == str(state["target"]["locationProfileDigest"])
            and str(active.get("simEpoch")) == str(state["target"]["simEpoch"])
        )
        restart_observed = already_promoted
        if not already_promoted:
            if not isinstance(pending_location, Mapping):
                raise LocationError("location_pending_missing")
            location_phase = pending_location.get("phase")
            if location_phase not in {"armed", "restarted"}:
                raise LocationError("location_phase_invalid")
            completed_userspace = state["restartCompletedUserspaceEpoch"]
            requested_userspace = state["restartRequestedUserspaceEpoch"]
            if completed_userspace:
                # The journal already records a completed restart. That is the
                # single authoritative fact for exactly-once: a momentarily
                # unreadable rootd receipt (for example a transient docker exec
                # failure) must never downgrade this to "not restarted" and
                # trigger a second destructive reboot that re-wipes SSAIDs.
                restart_observed = True
            elif requested_userspace:
                current_userspace_epoch = manager._userspace_runtime_epoch()
                if current_userspace_epoch is None:
                    return _regeneration_result(
                        state, ok=False, error="device_runtime_not_running"
                    )
                receipt = manager.regeneration_restart_receipt(
                    str(state["transactionId"])
                )
                if (
                    receipt.get("ok") is True
                    and requested_userspace != current_userspace_epoch
                ):
                    # The rootd receipt proves the delete+RIL+zygote command
                    # reached its final instruction; the changed epoch proves
                    # the requested restart took effect.
                    state = journal.advance(
                        "storage_identity_committed",
                        restartCompletedUserspaceEpoch=current_userspace_epoch,
                    )
                    restart_observed = True
        if not restart_observed and not state["restartRequestedUserspaceEpoch"]:
            # Persist the pre-restart userspace epoch before the reboot so a
            # crash between the reboot and the completion record stays
            # provable and never triggers a second restart.
            requested_userspace_epoch = manager._userspace_runtime_epoch()
            if requested_userspace_epoch is None:
                return _regeneration_result(
                    state, ok=False, error="device_runtime_not_running"
                )
            state = journal.advance(
                "storage_identity_committed",
                restartRequestedUserspaceEpoch=requested_userspace_epoch,
            )

        rebooted = manager.soft_reboot(
            require_health=False,
            reset_ssaid=not restart_observed,
            userspace_restart_observed=restart_observed,
            restart_receipt=str(state["transactionId"]),
        )
        if rebooted.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(rebooted.get("error") or "soft_reboot_timeout"),
                softReboot=rebooted,
            )
        new_epoch = manager._daemon_runtime_epoch()
        if new_epoch is None:
            return _regeneration_result(
                state, ok=False, error="device_runtime_not_running"
            )
        new_userspace_epoch = manager._userspace_runtime_epoch()
        if new_userspace_epoch is None:
            return _regeneration_result(
                state, ok=False, error="device_runtime_not_running"
            )
        if manager.regeneration_restart_receipt(
            str(state["transactionId"])
        ).get("ok") is not True:
            return _regeneration_result(
                state, ok=False, error="soft_reboot_receipt_missing"
            )
        state = journal.advance(
            "storage_identity_committed",
            restartCompletedUserspaceEpoch=new_userspace_epoch,
        )
        if not already_promoted:
            if location_phase == "armed":
                location_store.mark_restarted(new_epoch)
            location_state = location_store.load()
            if not isinstance(location_state, Mapping):
                raise LocationError("location_state_missing")
            digest = location_store.target_profile(location_state)["identityDigest"]
            verified = client.location_verify(digest, new_epoch)
            if (
                not isinstance(verified, dict)
                or verified.get("ok") is not True
                or verified.get("verified") is not True
            ):
                return _regeneration_result(
                    state, ok=False, error="location_verify_failed"
                )
            location_store.promote(new_epoch)
        healthy = client.health(timeout=60.0)
        if not isinstance(healthy, dict) or healthy.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error="soft_reboot_daemon_timeout",
            )
        identity = identity_store.load()
        pending_boot = (
            identity.get("pending") if isinstance(identity, Mapping) else None
        )
        active_boot = (
            identity.get("active") if isinstance(identity, Mapping) else None
        )
        active_boot_matches = (
            isinstance(active_boot, Mapping)
            and active_boot.get("bootId") == state["target"]["bootId"]
        )
        pending_boot_matches = (
            isinstance(pending_boot, Mapping)
            and pending_boot.get("bootId") == state["target"]["bootId"]
        )
        if pending_boot_matches:
            identity_store.mark_applied(str(pending_boot["containerEpoch"]))
        elif not active_boot_matches:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "boot identity target is missing after the soft reboot",
            )
        location_converged = manager.reconcile_location("converge")
        if location_converged.get("ok") is not True:
            return _regeneration_result(
                state,
                ok=False,
                error=str(
                    location_converged.get("error")
                    or "location_convergence_failed"
                ),
                location=location_converged,
            )
        state = journal.advance("soft_rebooted")
    google_reset_pending = not _regeneration_phase_at_least(
        state, "google_reset"
    )
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and not state.get("onlineCheckinRequested"):
        state = journal.advance(str(state["phase"]), onlineCheckinRequested=True)
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and not state.get("observedOnlineGsfDigest"):
        proxy = manager.reconcile_proxy_desired()
        if proxy.get("ok") is not True:
            return _regeneration_result(state, ok=False, error="google_online_checkin_failed")
    if google_reset_pending:
        google_identity = _regeneration_google_identity(
            manager,
            state,
            activate=True,
        )
    else:
        google_identity = _regeneration_google_identity(
            manager,
            state,
            activate=False,
        )
        if google_identity.get("ok") is not True:
            google_identity = _regeneration_google_identity(
                manager,
                state,
                activate=True,
            )
    if google_identity.get("ok") is not True:
        return _regeneration_result(
            state,
            ok=False,
            error=str(
                google_identity.get("error")
                or (
                    "google_identity_rotation_failed"
                    if google_reset_pending
                    else "google_identity_rotation_unverified"
                )
            ),
            googleIdentity=google_identity,
        )
    google_runtime = _regeneration_google_runtime_postcondition(manager, google_identity_mode)
    if google_runtime.get("ok") is not True:
        return _regeneration_result(
            state,
            ok=False,
            error=str(
                google_runtime.get("error")
                or "google_services_runtime_not_ready"
            ),
            googleIdentity=google_identity,
            googleRuntime=google_runtime.get("googleRuntime"),
        )
    if google_reset_pending:
        updates = (
            {"observedOnlineGsfDigest": google_identity["gsfAndroidIdSha256"]}
            if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE
            else {}
        )
        state = journal.advance("google_reset", **updates)
    if not _regeneration_phase_at_least(state, "verified"):
        state = journal.advance("verified")
    # The verified marker cannot make volatile runtime evidence durable:
    # re-prove the identical live target and Google postconditions used by
    # committed-cleanup immediately before committing/clearing.
    verified_live = _verify_regeneration_target_state(manager, identity_store, state)
    google_identity = verified_live["googleIdentity"]
    final_google_runtime = _regeneration_google_runtime_postcondition(manager, google_identity_mode)
    if final_google_runtime.get("ok") is not True:
        return _regeneration_result(
            state,
            ok=False,
            error=str(
                final_google_runtime.get("error")
                or "google_services_runtime_not_ready"
            ),
            googleIdentity=google_identity,
            googleRuntime=final_google_runtime.get("googleRuntime"),
        )
    state = journal.advance("committed")
    SnapshotStore.record_clone_identity_commit(manager, state["transactionId"])
    identity_store.clear_regeneration_stable(str(state["transactionId"]))
    manager.clear_regeneration_restart_receipt(str(state["transactionId"]))
    journal.clear()
    return _regeneration_success_result(
        state,
        resumed=resumed,
        google_identity=google_identity,
    )


def cmd_device_regenerate(args: argparse.Namespace) -> int:
    try:
        if args.dry_run:
            result = _regeneration_dry_run_result(
                RegenerationJournal(args.context).load()
            )
        else:
            result = _execute_device_regeneration(args)
    except (IdentityError, InstanceError, LocationError, StorageError) as exc:
        result = _regeneration_exception_result(args.context, exc)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_automation_plan(args: argparse.Namespace) -> int:
    result = runtime(args).automation_plan(args.script)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_automation_run_host(args: argparse.Namespace) -> int:
    manager = runtime(args)
    if args.execute:
        reconciled = manager.reconcile_bootstrap()
        if (
            reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            result = {
                "ok": False,
                "error": _bootstrap_error(reconciled),
                "bootstrap": reconciled,
            }
            print_json(result)
            return 1
    result = manager.automation_run_host(
        args.script,
        execute=args.execute,
        endpoint=daemon(args, manager).base,
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_automation_run(args: argparse.Namespace) -> int:
    result = bootstrap_client(args).run_automation(args.script)
    print_json(result)
    return 0 if result.get("ok", False) else 1

def _read_automation_source(path: Path) -> str:
    if not path.is_file():
        raise InstanceError("script_unreadable", "automation script must be a regular file")
    try:
        with path.open("rb") as stream:
            source = stream.read(MAX_INLINE_SCRIPT_BYTES + 1)
    except OSError as exc:
        raise InstanceError("script_unreadable", "automation script could not be read") from exc
    if len(source) > MAX_INLINE_SCRIPT_BYTES:
        raise InstanceError("script_too_large", "automation script exceeds 512 KiB")
    try:
        script = source.decode("utf-8")
    except UnicodeError as exc:
        raise InstanceError("script_invalid_encoding", "automation script must be UTF-8") from exc
    if not script.strip():
        raise InstanceError("script_empty", "automation script must not be empty")
    return script


def cmd_automation_job(args: argparse.Namespace) -> int:
    action = args.job_action
    if action == "start":
        path = Path(args.script).expanduser()
        script = _read_automation_source(path)
        result = bootstrap_client(args).automation_job_start(args.name or path.name, script, args.timeout_ms)
    elif action == "cancel":
        result = bootstrap_client(args).automation_job_cancel(args.job_id)
    elif action == "status":
        result = transport_client(args).automation_job_status(args.job_id)
    else:
        result = transport_client(args).automation_jobs()
    print_json(result)
    return 0 if result.get("ok") is True else 1



def cmd_input_deploy(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_input_helper(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_input_tap(args: argparse.Namespace) -> int:
    result = transport_client(args).tap(args.x, args.y)
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_input_swipe(args: argparse.Namespace) -> int:
    result = transport_client(args).swipe(args.x1, args.y1, args.x2, args.y2, args.duration_ms)
    print_json(result)
    return 0 if result.get("ok", False) else 1


_INPUT_KEY_CODES = {
    "power": 116, "volume-up": 115, "volume-down": 114, "back": 158,
    "home": 172, "app-switch": 580, "enter": 28, "backspace": 14,
}
_UI_SELECTOR_FIELDS = {
    "text": "text", "text_contains": "textContains", "id": "id",
    "desc": "desc", "class_name": "className", "index": "index",
}
_UI_READ_ACTIONS = frozenset({"find", "exists", "waitFor"})


def _input_key_code(value: str) -> int:
    code = _INPUT_KEY_CODES.get(value.lower())
    if code is not None:
        return code
    try:
        code = int(value)
    except ValueError:
        code = -1
    if code not in _INPUT_KEY_CODES.values():
        raise argparse.ArgumentTypeError("expected a supported key name or Linux key code")
    return code


def _public_input_result(result: dict[str, Any]) -> dict[str, Any]:
    # Native helper output can include the arguments that were sent to it.
    if result.get("ok") is not True:
        code = result.get("error")
        return {"ok": False, "error": (
            code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code)
            else "input_failed"
        )}
    return {"ok": True, **{
        key: result[key] for key in ("driverLayer", "fallback") if isinstance(result.get(key), bool)
    }}


def cmd_input_longpress(args: argparse.Namespace) -> int:
    if args.x < 0 or args.y < 0 or not 200 <= args.duration_ms <= 15000:
        raise InstanceError("invalid_request", "invalid longpress arguments")
    result = _public_input_result(transport_client(args).longpress(args.x, args.y, args.duration_ms))
    print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_pinch(args: argparse.Namespace) -> int:
    if (
        args.cx < 0 or args.cy < 0
        or not 10 <= args.start_radius <= 2000
        or not 10 <= args.end_radius <= 2000
        or args.start_radius == args.end_radius
        or not 50 <= args.duration_ms <= 15000
    ):
        raise InstanceError("invalid_request", "invalid pinch arguments")
    result = _public_input_result(transport_client(args).pinch(
        args.cx, args.cy, args.start_radius, args.end_radius, args.duration_ms,
    ))
    print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_key(args: argparse.Namespace) -> int:
    result = _public_input_result(transport_client(args).input_key(args.key_code))
    print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_text(args: argparse.Namespace) -> int:
    if not 0 < len(args.text) <= 2048 or "\0" in args.text:
        raise InstanceError("invalid_request", "invalid input text")
    result = _public_input_result(transport_client(args).input_text(args.text))
    print_json(result)
    return 0 if result["ok"] else 1


def cmd_ui_dump(args: argparse.Namespace) -> int:
    result = transport_client(args).ui_hierarchy()
    print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_ui_action(args: argparse.Namespace) -> int:
    selector = {
        name: value for attr, name in _UI_SELECTOR_FIELDS.items()
        if (value := getattr(args, "selector_" + attr)) is not None
    }
    if not selector:
        raise InstanceError("invalid_selector", "specify at least one UI selector field")
    if selector.get("textContains") == "" or (
        "index" in selector and selector["index"] < 0
    ):
        raise InstanceError("invalid_selector", "invalid UI selector field")
    operation = args.ui_op
    request: dict[str, Any] = {"op": operation, "selector": selector}
    if operation == "waitFor":
        if not 0 <= args.timeout_ms <= 30000:
            raise InstanceError("invalid_request", "UI wait timeout must be between 0 and 30000 ms")
        request["timeoutMs"] = args.timeout_ms
    elif operation == "inputText":
        if not 0 < len(args.input_text) <= 2048 or "\0" in args.input_text:
            raise InstanceError("invalid_request", "invalid input text")
        request["text"] = args.input_text
    read_only = operation in _UI_READ_ACTIONS
    client = transport_client(args) if read_only else bootstrap_client(args)
    result = client.ui_action(request)
    if not read_only:
        result = _public_input_result(result)
    elif operation == "waitFor" and result.get("ok") is True and result.get("node") is None:
        result = {"ok": False, "error": "ui_node_not_found"}
    print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_app_install(args: argparse.Namespace) -> int:
    raw_path = str(args.path)
    expanded = Path(raw_path).expanduser()
    split_paths = tuple(getattr(args, "splits", None) or ())
    no_replace = bool(getattr(args, "no_replace", False))
    grant_permissions = bool(getattr(args, "grant_permissions", False))
    is_guest_only = (
        not split_paths
        and raw_path.startswith(("/data/", "/sdcard/"))
        and not os.path.lexists(expanded)
        and not no_replace
        and not grant_permissions
    )
    if is_guest_only:
        return _emit_research_result(args, bootstrap_client(args).app_install(raw_path))
    result = _research(args, mutate=True).app_install(
        raw_path,
        split_paths=split_paths,
        replace=not no_replace,
        grant_permissions=grant_permissions,
    )
    return _emit_research_result(args, result)
def cmd_app_uninstall(args: argparse.Namespace) -> int:
    result = _research(args, mutate=True).app_uninstall(
        args.package,
        keep_data=bool(getattr(args, "keep_data", False)),
    )
    return _emit_research_result(args, result)


def cmd_app_launch(args: argparse.Namespace) -> int:
    blocked = _check_not_protected_app_target(args.component)
    if blocked is not None:
        return _emit_research_result(args, blocked)
    result = _research(args, mutate=True).app_start(
        args.component,
        wait=bool(getattr(args, "wait", False)),
        debug=bool(getattr(args, "debug", False)),
    )
    return _emit_research_result(args, result)


def cmd_app_list(args: argparse.Namespace) -> int:
    if getattr(args, "third_party", False):
        scope = "third-party"
    elif getattr(args, "system", False):
        scope = "system"
    else:
        scope = "all"
    return _emit_research_result(args, _research(args, mutate=False).app_list(scope=scope))


def cmd_app_info(args: argparse.Namespace) -> int:
    return _emit_research_result(args, _research(args, mutate=False).app_info(args.package))


def cmd_app_clear(args: argparse.Namespace) -> int:
    return _emit_research_result(args, _research(args, mutate=True).app_clear(args.package))


def cmd_app_stop(args: argparse.Namespace) -> int:
    return _emit_research_result(args, _research(args, mutate=True).app_stop(args.package))


def cmd_app_grant(args: argparse.Namespace) -> int:
    return _emit_research_result(
        args,
        _research(args, mutate=True).app_grant(args.package, args.permission),
    )


def cmd_app_revoke(args: argparse.Namespace) -> int:
    return _emit_research_result(
        args,
        _research(args, mutate=True).app_revoke(args.package, args.permission),
    )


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
        if type(lines) is not int or not 1 <= lines <= _MAX_LOGCAT_READ_LINES:
            raise ResearchError(
                "logcat_bounds_invalid",
                f"lines must be between 1 and {_MAX_LOGCAT_READ_LINES}",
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
        print_json(_sanitize_research_result(exc.as_dict(), project_root=project_root, state_root=state_root))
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
        clean_line = _redact_research_text(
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
            print_json(_sanitize_research_result(exc.as_dict(), project_root=project_root, state_root=state_root))
            return 1

    pids: list[int] = []
    if pkg is not None:
        pid_res = controller._daemon(timeout=10.0).root_exec(f"pidof {shlex.quote(pkg)} || true")
        if not isinstance(pid_res, Mapping) or pid_res.get("ok") is not True:
            print_json(
                ResearchError(
                    "logcat_pid_resolution_failed",
                    "failed to resolve package PID",
                    schema=LOGCAT_SCHEMA,
                ).as_dict()
            )
            return 1
        pids = [int(tok) for tok in str(pid_res.get("stdout", "")).split() if tok.isdigit()]
        if not pids:
            print_json(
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
        print_json(
            ResearchError(
                "runtime_not_running",
                "owned Android runtime is not running",
                schema=LOGCAT_SCHEMA,
            ).as_dict()
        )
        return 1

    adb_bin = which("adb")
    if adb_bin is None:
        print_json(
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
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        bufsize=0,
    )
    try:
        if proc.stdout is not None:
            for raw_line in _iter_bounded_binary_lines(proc.stdout):
                if emit_line(raw_line, pid_filter):
                    emitted += 1
        returncode = proc.wait()
        if returncode != 0 and emitted == 0:
            print_json(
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
    if type(args.lines) is not int or not 1 <= args.lines <= _MAX_LOGCAT_READ_LINES:
        return _emit_research_result(
            args,
            ResearchError(
                "logcat_bounds_invalid",
                f"lines must be between 1 and {_MAX_LOGCAT_READ_LINES}",
                schema=LOGCAT_SCHEMA,
            ).as_dict(),
        )
    if args.follow:
        context = getattr(args, "context", None)
        return _stream_logcat_follow(
            _research(args, mutate=False),
            package=args.package,
            tag=args.tag,
            level=args.level,
            lines=args.lines,
            as_json=bool(args.json),
            project_root=getattr(context, "project_root", None),
            state_root=getattr(context, "state_root", None),
        )
    result = _research(args, mutate=False).logcat_read(
        package=args.package,
        tag=args.tag,
        min_level=args.level,
        lines=args.lines,
    )
    return _emit_research_result(args, result)


def cmd_port(args: argparse.Namespace) -> int:
    action = args.port_action
    if action == "list":
        return _emit_research_result(args, _research(args, mutate=False).port_forward_list())
    controller = _research(args, mutate=True)
    if action == "forward":
        remote: Any = int(args.remote) if isinstance(args.remote, str) and args.remote.isdigit() else args.remote
        return _emit_research_result(
            args,
            controller.port_rule_add("forward", args.local_port, remote, rebind=bool(args.rebind)),
        )
    if action == "reverse":
        host: Any = int(args.host_port) if isinstance(args.host_port, str) and args.host_port.isdigit() else args.host_port
        return _emit_research_result(
            args,
            controller.port_rule_add("reverse", args.guest_port, host, rebind=bool(args.rebind)),
        )
    if action == "remove":
        return _emit_research_result(args, controller.port_rule_remove(args.direction, args.port))
    if action == "clear":
        if getattr(args, "reverse_only", False):
            return _emit_research_result(args, controller.port_reverse_clear())
        return _emit_research_result(
            args,
            controller.port_forward_clear(include_reverse=not bool(getattr(args, "forwards_only", False))),
        )
    return _emit_research_result(args, controller.port_forward_reconcile())


def cmd_gc(args: argparse.Namespace) -> int:
    from .gc import run_gc

    result = run_gc(
        args.project_root,
        dry_run=bool(args.dry_run),
        keep_images=max(0, int(args.keep_images)),
        include_fstrim=bool(args.include_fstrim),
        instance_name=getattr(args, "instance_name", None),
    )
    print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_jdwp(args: argparse.Namespace) -> int:
    action = args.jdwp_action
    if action == "list":
        return _emit_research_result(args, _research(args, mutate=False).jdwp_list())
    controller = _research(args, mutate=True)
    if action in {"set", "set-debug-app"}:
        return _emit_research_result(
            args,
            controller.jdwp_set_debug_app(
                args.package,
                wait=not bool(args.no_wait),
                persistent=bool(args.persistent),
            ),
        )
    if action in {"clear", "clear-debug-app"}:
        return _emit_research_result(args, controller.jdwp_clear_debug_app())
    if action == "attach":
        target: Any = int(args.target) if isinstance(args.target, str) and args.target.isdigit() else args.target
        return _emit_research_result(
            args,
            controller.jdwp_attach(
                target,
                local_port=args.local_port,
                wait_for_debugger=bool(args.wait),
            ),
        )
    return _emit_research_result(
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
        return _emit_research_result(
            args,
            _research(args, mutate=False).network_shape_status(interface=args.interface),
        )
    controller = _research(args, mutate=True)
    if action == "clear":
        return _emit_research_result(args, controller.network_shape_clear(interface=args.interface))
    if action == "reconcile":
        return _emit_research_result(args, controller.network_shape_reconcile())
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
        return _emit_research_result(
            args,
            ResearchError(
                "network_profile_custom_flags_only",
                "custom shaping parameters may only be passed with profile 'custom'",
                schema=NETWORK_SHAPING_SCHEMA,
            ).as_dict(),
        )
    return _emit_research_result(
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


class _InstrumentationDaemonAdapter:
    def __init__(self, args: argparse.Namespace, manager: RuntimeManager) -> None:
        self._args = args
        self._manager = manager
        self._client: Optional[DaemonClient] = None

    def reset(self) -> None:
        self._client = None

    def _ready_client(self) -> DaemonClient:
        if self._client is None:
            _require_daemon_bootstrap(self._manager)
            self._client = daemon(self._args, self._manager)
        return self._client

    def app_install(self, path: str) -> dict[str, Any]:
        return self._ready_client().app_install(path)

    def screenshot(self, max_size: int = 1080, fmt: str = "png", quality: int = 85) -> bytes:
        return self._ready_client().screenshot(max_size, fmt, quality)


def cmd_test_instrument(args: argparse.Namespace) -> int:
    with cli_operation_lock(args):
        args._operation_lock_held = True
        mgr = runtime(args)
        adapter = _InstrumentationDaemonAdapter(args, mgr)

        def restore_snapshot(name: str) -> dict[str, Any]:
            adapter.reset()
            restored = SnapshotStore(mgr).restore(name)
            adapter.reset()
            return restored

        runner = InstrumentationRunner(mgr, adapter, snapshot_restore=restore_snapshot)
        try:
            report = runner.run(
                app_apk=args.app_apk,
                test_apk=args.test_apk,
                runner=args.runner,
                args=args.test_args or None,
                snapshot=args.snapshot,
                junit_out=args.junit_out,
                artifacts_dir=args.artifacts_dir,
                timeout_seconds=args.timeout_seconds,
            )
        except InstanceError as exc:
            payload = exc.as_dict()
            payload.setdefault("schema", INSTRUMENTATION_SCHEMA)
            print_json(payload)
            return 1
        print_json(report)
        exit_code = report.get("exitCode")
        if type(exit_code) is int:
            return exit_code
        return 0 if report.get("ok") is True else 1


def cmd_capture(args: argparse.Namespace) -> int:
    action = args.capture_action
    if action == "status":
        return _emit_research_result(args, _research(args, mutate=False).capture_status())
    controller = _research(args, mutate=True)
    if action == "start":
        if args.bpf is not None and args.filter is not None and args.bpf != args.filter:
            return _emit_research_result(
                args,
                ResearchError(
                    "capture_bpf_conflict",
                    "conflicting --bpf and --filter values",
                    schema=CAPTURE_SCHEMA,
                ).as_dict(),
            )
        bpf = args.bpf if args.bpf is not None else (args.filter or "")
        return _emit_research_result(
            args,
            controller.capture_start(
                interface=args.interface,
                duration_sec=args.duration_sec,
                max_mb=args.max_mb,
                bpf=bpf,
            ),
        )
    if action == "purge":
        return _emit_research_result(args, controller.capture_purge(capture_id=args.capture_id))
    out_path = args.out
    if out_path is not None:
        expanded = os.path.expanduser(os.fspath(out_path))
        if os.path.lexists(expanded):
            try:
                mode = os.lstat(expanded).st_mode
            except OSError:
                mode = 0
            if not stat.S_ISREG(mode):
                return _emit_research_result(
                    args,
                    ResearchError(
                        "capture_output_unsafe",
                        "refusing to write capture to non-regular output path",
                        schema=CAPTURE_SCHEMA,
                    ).as_dict(),
                )
        return _emit_research_result(
            args,
            controller.capture_stop(
                capture_id=args.capture_id,
                out_path=out_path,
                purge_engine=not bool(args.keep_engine),
            ),
        )
    return _emit_research_result(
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
        return _emit_research_result(args, _inspect_status(_research(args, mutate=False)))
    if action == "ca-list":
        return _emit_research_result(args, _research(args, mutate=False).ca_list())
    controller = _research(args, mutate=True)
    if action == "ca-install":
        return _emit_research_result(
            args,
            controller.ca_install(args.cert, propagate_namespaces=not bool(args.no_propagate)),
        )
    if action == "ca-clear":
        if args.cert:
            return _emit_research_result(args, controller.ca_remove(args.cert, rollback_if_empty=True))
        return _emit_research_result(
            args,
            controller.ca_rollback(restart_runtime=bool(args.restart)),
        )
    return _emit_research_result(args, _inspect_cleanup(controller))


def cmd_hide_deploy(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_hide_helper(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_deploy_overlay(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_hide_helper(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1




def cmd_netctl_deploy(args: argparse.Namespace) -> int:
    result = runtime(args).deploy_netctl_helper(args.path, args.remote_path)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_netctl_status(args: argparse.Namespace) -> int:
    result = runtime(args).netctl_status(args.ifname)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_netctl_set_mac(args: argparse.Namespace) -> int:
    result = runtime(args).netctl_set_mac(args.mac, args.ifname)
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_overlay_status(args: argparse.Namespace) -> int:
    result = runtime(args).overlay_status()
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_cleanup_overlay(args: argparse.Namespace) -> int:
    result = runtime(args).overlay_cleanup()
    print_json(result)
    return 0 if result.get("ok") else 1

def cmd_hide_status(args: argparse.Namespace) -> int:
    result = transport_client(args).hide_status()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_hide_apply(args: argparse.Namespace) -> int:
    policy = read_json_file(args.policy) if args.policy else None
    result = bootstrap_client(args).hide_apply(policy)
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_ota_make(args: argparse.Namespace) -> int:
    result = runtime(args).make_ota_bundle(
        args.version,
        channel=args.channel,
        min_runtime_schema=args.min_runtime_schema,
        signing_key=str(Path(args.signing_key_file).expanduser().absolute()) if args.signing_key_file else None,
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_ota_install_bundle(args: argparse.Namespace) -> int:
    result = runtime(args).apply_ota_bundle(
        args.bundle, pubkey_b64=args.pubkey, require_signature=args.require_signature,
    )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_ota_check(args: argparse.Namespace) -> int:
    result = transport_client(args).ota_check()
    print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_ota_apply(args: argparse.Namespace) -> int:
    result = bootstrap_client(args).ota_apply(args.channel)
    print_json(result)
    return 0 if result.get("ok", False) else 1







def cmd_ebpf_build(args: argparse.Namespace) -> int:
    result = runtime(args).build_shared_protection()
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_ebpf_action(args: argparse.Namespace) -> int:
    manager = runtime(args)
    action = args.ebpf_action
    if action == "load":
        result = manager.maintain_shared_protection()
    elif action == "status":
        result = manager.shared_protection_status()
    elif action == "smoke":
        result = manager.smoke_shared_protection()
    else:
        result = manager.unload_shared_ebpf(
            maintenance=bool(getattr(args, "maintenance", False)),
        )
    print_json(result)
    return 0 if result.get("ok") else 1


def cmd_mcp_config(args: argparse.Namespace) -> int:
    print_json({
        "mcpServers": {
            "xenoid": {
                "command": "xenoid-mcp",
                "args": [],
                "env": {
                    "XENOID_INSTANCE": args.context.instance_name,
                },
            }
        }
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="xenoid", description="Xenoid Android runtime CLI")
    p.add_argument(
        "--instance",
        help="immutable instance name (default: XENOID_INSTANCE or default)",
    )
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="top_command", required=True)

    s = sub.add_parser("install-runtime", help="install macOS runtime dependencies via Homebrew and start Colima")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_install_runtime)

    s = sub.add_parser("doctor", help="check installation, host dependencies, and the live runtime")
    s.add_argument("--full", action="store_true", help="also build artifacts and run exhaustive runtime smoke checks")
    s.add_argument("--require-runtime", action="store_true", help="fail when Android is not running and ready")
    s.add_argument("--out", help="also write the JSON report to this path")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("up", help="converge the complete Xenoid production runtime")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--skip-build", action="store_true", help="validate and use existing artifact records without compiling")
    s.set_defaults(func=cmd_up)


    s = sub.add_parser("linux-binderfs", help="setup Linux binderfs devices for redroid")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_linux_binderfs)



    s = sub.add_parser("runtime-build-image", help="build custom redroid Docker image with Xenoid payloads")
    s.add_argument("--image", help="base redroid image")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_runtime_build_image)

    s = sub.add_parser("runtime-context", help="create custom redroid Docker build context with Xenoid payloads")
    s.add_argument("--image", help="base redroid image")
    s.set_defaults(func=cmd_runtime_context)

    s = sub.add_parser("make-rootfs", help="build/refresh ext4 rootfs+data loop images for the pivot entrypoint")
    s.set_defaults(func=cmd_make_rootfs)

    s = sub.add_parser("build", help="build daemon APK and native helpers")
    bsub = s.add_subparsers(required=True)
    for command, target in (
        ("daemon", "daemon"),
        ("keymint", "keymint"),
        ("input", "input"),
        ("hide", "hide"),
        ("profile", "profile"),
        ("netctl", "netctl"),
        ("gralloc", "gralloc"),
        ("hwcomposer", "hwcomposer"),
        ("ril", "ril"),
        ("radio-config", "radioConfig"),
    ):
        build_target = bsub.add_parser(command)
        build_target.set_defaults(
            artifact_target=target,
            artifact_force=target == "keymint",
            func=cmd_build_target,
        )
    build_all = bsub.add_parser("all")
    build_all.add_argument(
        "--force",
        action="store_true",
        help="rebuild every artifact and verify deterministic output",
    )
    build_all.set_defaults(func=cmd_build_all)

    s = sub.add_parser("verify-release", help="verify a Xenoid release bundle manifest and required artifacts")
    s.add_argument("archive")
    s.set_defaults(func=cmd_verify_release)

    s = sub.add_parser("package-release", help="package transferable Xenoid release bundle")
    s.add_argument("--version", default=__version__)
    s.set_defaults(func=cmd_package_release)


    s = sub.add_parser("instance", help="list initialized Xenoid instances")
    instance_sub = s.add_subparsers(dest="instance_command", required=True)
    instance_list = instance_sub.add_parser("list", help="list initialized instances")
    instance_list.set_defaults(func=cmd_instance_list)

    s = sub.add_parser("config", help="show or update selected instance config")
    csub = s.add_subparsers(required=True)
    cs = csub.add_parser("show")
    cs.set_defaults(func=cmd_config_show)
    cset = csub.add_parser("set")
    cset.add_argument("--backend")
    cset.add_argument("--image")
    cset.add_argument("--gpu-mode", choices=["auto", "drm", "guest"])
    cset.add_argument("--gpu-render-node")
    cset.add_argument("--display-refresh-hz", type=int, choices=[60, 120])
    cset.add_argument("--memory-mb", type=int)
    cset.add_argument("--cpus", type=float)
    cset.add_argument("--shm-size-mb", type=int)
    cset.add_argument("--pids-limit", type=int)
    cset.add_argument("--runtime-image-tag")
    cset.add_argument("--docker-context")
    cset.add_argument(
        "--network-dns-server",
        dest="network_dns_servers",
        action="append",
        metavar="ADDRESS",
    )
    cset.add_argument("--auto-build-runtime-image", action=argparse.BooleanOptionalAction, default=None)
    cset.set_defaults(func=cmd_config_set)
    s = sub.add_parser(
        "google-services",
        help="manage the optional pinned Google Mobile Services runtime",
    )
    google = s.add_subparsers(required=True)
    google_import = google.add_parser(
        "import-mindthegapps",
        help="verify and import the pinned official MindTheGapps source release",
    )
    google_import.add_argument("archive")
    google_import.add_argument("certificate")
    google_import.set_defaults(func=cmd_google_services_import)
    google_import_microg = google.add_parser(
        "import-microg",
        help="verify and import the pinned official microG GmsCore and GsfProxy APKs",
    )
    google_import_microg.add_argument("gmscore")
    google_import_microg.add_argument("gsfproxy")
    google_import_microg.set_defaults(func=cmd_google_services_import_microg)
    google_releases = google.add_parser(
        "releases",
        help="list the pinned Google services release registry",
    )
    google_releases.set_defaults(func=cmd_google_services_registry)
    google_status = google.add_parser(
        "status",
        help="show configured, bound, image, rootfs, and live runtime state",
    )
    google_status.add_argument("--require-runtime", action="store_true")
    google_status.set_defaults(func=cmd_google_services_status)
    google_rollback = google.add_parser("rollback-store", help="restore the pinned factory Phonesky APK by removing its installed update")
    google_rollback.set_defaults(func=cmd_google_services_rollback_store)
    google_enable = google.add_parser(
        "enable",
        help="enable the pinned release before first Android data creation",
    )
    google_enable.add_argument(
        "--release",
        default=MICROG_PLAY_RELEASE,
        choices=list(registered_releases(selectable_only=True)),
    )
    google_enable.set_defaults(func=cmd_google_services_enable)
    google_disable = google.add_parser(
        "disable",
        help="disable Google services before first Android data creation",
    )
    google_disable.set_defaults(func=cmd_google_services_disable)


    s = sub.add_parser("init", help="initialize the selected immutable instance")
    s.add_argument("--image")
    s.add_argument("--backend")
    s.add_argument("--gpu-mode", choices=["auto", "drm", "guest"])
    s.add_argument("--gpu-render-node")
    s.add_argument("--display-refresh-hz", type=int, choices=[60, 120])
    s.add_argument("--memory-mb", type=int)
    s.add_argument("--cpus", type=float)
    s.add_argument("--shm-size-mb", type=int)
    s.add_argument("--pids-limit", type=int)
    s.add_argument("--config", help="operational config template to merge (e.g. examples/config-macos-colima.json)")
    s.add_argument("--from", dest="from_instance", help="clone operational config from an existing instance")
    s.add_argument("--clone-data", action="store_true", help="copy Android data from --from")
    s.add_argument("--keep-device-identity", action="store_true", help="retain the cloned device identity")
    s.add_argument("--from-snapshot", metavar="NAME", help="copy Android data from a snapshot of --from")
    s.add_argument(
        "--no-google-services",
        action="store_true",
        help="create this instance with Google services disabled",
    )
    s.set_defaults(func=cmd_init)


    s = sub.add_parser("start", help="start the low-level Android runtime without full Xenoid state convergence")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--no-wait", action="store_true", help="do not wait for adb boot")
    s.add_argument("--start-colima", action="store_true", help="run colima start before docker run")
    s.add_argument("--install-daemon", help="install daemon APK after boot")
    s.add_argument("--no-adb-root", action="store_true", help="skip adb root after boot")
    s.add_argument("--skip-preflight", action="store_true", help="skip runtime preflight checks")
    s.add_argument("--recreate", action="store_true", help="replace an existing container so image and runtime arguments take effect")
    s.set_defaults(func=cmd_start)

    s = sub.add_parser("stop", help="stop and retain the owned Android runtime container")
    s.set_defaults(func=cmd_stop)

    s = sub.add_parser(
        "delete",
        help="delete the selected instance and release its owned resources",
    )
    s.add_argument(
        "--dry-run",
        action="store_true",
        help="report the resources that would be released without deleting",
    )
    s.set_defaults(func=cmd_delete)

    s = sub.add_parser("logs", help="collect Docker/ADB runtime logs")
    s.add_argument("--out-dir")
    s.set_defaults(func=cmd_logs)

    def add_console_address(command: argparse.ArgumentParser) -> None:
        command.add_argument("--bind", choices=("127.0.0.1", "localhost", "::1"), default=_CONSOLE_BIND)
        command.add_argument("--port", type=int, default=_CONSOLE_PORT)

    s = sub.add_parser("console", help="run the authenticated Xenoid Web Console on loopback")
    add_console_address(s)
    s.add_argument("--open-browser", action="store_true")
    s.set_defaults(func=cmd_console)

    s = sub.add_parser("view", help="open scrcpy or the Xenoid Web Console")
    s.add_argument("--web", action="store_true", help="open the URL of a running Web Console")
    add_console_address(s)
    s.set_defaults(func=cmd_view)

    s = sub.add_parser("screenshot", help="capture the screen to a private host file")
    s.add_argument("--out", required=True, metavar="FILE")
    s.add_argument("--max-size", type=int, default=1080, metavar="PIXELS")
    s.add_argument("--format", choices=("png", "jpeg"), default="png")
    s.add_argument("--quality", type=int, default=85)
    s.set_defaults(func=cmd_screenshot)

    def add_snapshot_commands(parser: argparse.ArgumentParser, *, fleet: bool = False) -> None:
        operations = parser.add_subparsers(dest="operation" if fleet else "snapshot_action", required=True)
        for operation in ("create", "list", "restore", "delete"):
            command = operations.add_parser(operation)
            if operation != "list":
                command.add_argument("name")
            if operation == "create":
                command.add_argument("--description", default="")
            if fleet:
                add_fleet_targets(command)
            else:
                command.set_defaults(func=cmd_snapshot)

    s = sub.add_parser("snapshot", help="manage crash-safe Android data checkpoints")
    add_snapshot_commands(s)
    s = sub.add_parser("storage", help="manage retained Android data backups")
    storage = s.add_subparsers(required=True)
    storage.add_parser("prune-backups").set_defaults(func=cmd_prune_backups)

    def add_fleet_targets(command: argparse.ArgumentParser) -> None:
        targets = command.add_mutually_exclusive_group(required=True)
        targets.add_argument("--instances", metavar="A,B,C", help="comma-separated instance names")
        targets.add_argument("--all", dest="all_instances", action="store_true", help="select all initialized instances")
        command.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)

    s = sub.add_parser("fleet", help="operate on multiple initialized instances")
    fleet = s.add_subparsers(dest="fleet_action", required=True)
    s.set_defaults(func=cmd_fleet)
    for action in ("status", "up", "stop", "install", "location", "run"):
        command = fleet.add_parser(action)
        add_fleet_targets(command)
        if action == "up":
            command.add_argument("--skip-build", action="store_true")
            command.add_argument("--dry-run", action="store_true")
        elif action == "install":
            command.add_argument("apk_path", metavar="APK")
        elif action == "location":
            command.add_argument("country_code", metavar="COUNTRY")
            command.add_argument("--no-converge", dest="converge", action="store_false")
        elif action == "run":
            command.add_argument("script", metavar="SCRIPT")
    add_snapshot_commands(fleet.add_parser("snapshot"), fleet=True)

    s = sub.add_parser("status", help="observe runtime state and report the recommended convergence action")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("adb", help="run adb against xenoid target")
    s.add_argument("adb_args", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_adb)

    s = sub.add_parser("daemon", help="daemon API helpers")
    dsub = s.add_subparsers(required=True)
    h = dsub.add_parser("health")
    h.set_defaults(func=cmd_daemon_health)
    di = dsub.add_parser("install")
    di.add_argument("apk")
    di.set_defaults(func=cmd_daemon_install)
    ds = dsub.add_parser("start")
    ds.set_defaults(func=cmd_daemon_start)
    de = dsub.add_parser("ensure")
    de.set_defaults(func=cmd_daemon_ensure)
    s = sub.add_parser("location", help="manage the explicit, proxy-independent device location identity")
    location = s.add_subparsers(required=True)
    location_list = location.add_parser("list", help="list supported countries without contacting the runtime")
    location_list.set_defaults(func=cmd_location_list)
    location_status = location.add_parser("status", help="show masked host and Android location identity state")
    location_status.add_argument("--check", action="store_true", help="require matching active host and Android digests in the current runtime epoch")
    location_status.set_defaults(func=cmd_location_status)
    location_set = location.add_parser("set", help="select a country and converge SIM, carrier, LTE cell, locale, and timezone")
    location_set.add_argument("country", help="ISO 3166-1 alpha-2 country code (see location list)")
    location_set.set_defaults(func=cmd_location_set)
    location_coords = location.add_parser("set-coords", help="persist and publish GNSS latitude/longitude")
    location_coords.add_argument("latitude", type=float)
    location_coords.add_argument("longitude", type=float)
    location_coords.add_argument("--altitude", type=float, default=0.0, metavar="METERS")
    location_coords.add_argument("--accuracy", type=float, default=5.0, metavar="METERS")
    location_coords.set_defaults(func=cmd_location_set_coords)
    location_apply = location.add_parser("apply", help="converge the persisted location identity (internal up path)")
    location_apply.add_argument("--default", help="country applied when no location state exists yet")
    location_apply.set_defaults(func=cmd_location_apply)

    s = sub.add_parser("cellular", help="low-level cellular radio smoke view")
    cellular = s.add_subparsers(required=True)
    cellular_status = cellular.add_parser("status", help="show masked location state and radio properties")
    cellular_status.set_defaults(func=cmd_cellular_status)

    s = sub.add_parser(
        "proxy",
        help="manage the selected instance global proxy without putting credentials in argv",
    )
    proxy = s.add_subparsers(required=True)
    proxy_status = proxy.add_parser("status", help="show redacted proxy status")
    proxy_status.add_argument(
        "--check",
        action="store_true",
        help="request and wait for a fresh instance/runtime-bound check",
    )
    proxy_status.set_defaults(func=cmd_proxy_status)

    def add_proxy_policy_flags(
        command: argparse.ArgumentParser,
        *,
        include_kind: bool = True,
    ) -> None:
        if include_kind:
            command.add_argument(
                "--kind",
                choices=["endpoint", "uri_list", "clash", "subscription"],
                help="source structure (inferred from content when omitted)",
            )
        command.add_argument("--name", help="desired node name")
        command.add_argument(
            "--udp",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="allow UDP proxying (default: --udp)",
        )
        command.add_argument(
            "--ipv6",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="allow IPv6 proxying and require it in the data-plane proof (default: --ipv6)",
        )
        command.add_argument(
            "--allow-insecure-http",
            action="store_true",
            help="explicitly allow an insecure HTTP source",
        )
        command.add_argument(
            "--enable",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="enable after configuring (default: --enable)",
        )

    proxy_set = proxy.add_parser(
        "set",
        help="set a source from stdin or a current-user-owned mode-0600 file",
    )
    proxy_set_input = proxy_set.add_mutually_exclusive_group(required=True)
    proxy_set_input.add_argument(
        "--stdin",
        action="store_true",
        help="read at most 1 MiB from stdin",
    )
    proxy_set_input.add_argument(
        "--prompt",
        action="store_true",
        help="read one endpoint or URI without terminal echo",
    )
    proxy_set_input.add_argument(
        "--source-file",
        metavar="FILE",
        help="read a regular, non-symlink, current-user-owned mode-0600 file",
    )
    add_proxy_policy_flags(proxy_set)
    proxy_set.set_defaults(func=cmd_proxy_set)
    proxy_subscribe = proxy.add_parser(
        "subscribe",
        help="set an online configuration URL from stdin or a private file",
    )
    proxy_subscribe_input = proxy_subscribe.add_mutually_exclusive_group(required=True)
    proxy_subscribe_input.add_argument(
        "--stdin",
        action="store_true",
        help="read one HTTP(S) subscription URL from stdin",
    )
    proxy_subscribe_input.add_argument(
        "--prompt",
        action="store_true",
        help="read one subscription URL without terminal echo",
    )
    proxy_subscribe_input.add_argument(
        "--source-file",
        metavar="FILE",
        help="read one HTTP(S) subscription URL from a mode-0600 file",
    )
    add_proxy_policy_flags(proxy_subscribe, include_kind=False)
    proxy_subscribe.set_defaults(func=cmd_proxy_set, kind="subscription")

    proxy_import = proxy.add_parser(
        "import",
        help="import a regular, non-symlink, current-user-owned mode-0600 FILE",
    )
    proxy_import.add_argument(
        "file",
        metavar="FILE",
        help="Clash or URI-list source; must be current-user-owned mode 0600",
    )
    add_proxy_policy_flags(proxy_import)
    proxy_import.set_defaults(func=cmd_proxy_set, stdin=False, source_file=None)

    proxy_on = proxy.add_parser("on", help="enable the configured source")
    proxy_on.set_defaults(func=cmd_proxy_enabled, proxy_enabled=True)
    proxy_off = proxy.add_parser(
        "off",
        help="disable proxying while preserving the configured source",
    )
    proxy_off.set_defaults(func=cmd_proxy_enabled, proxy_enabled=False)
    proxy_clear = proxy.add_parser("clear", help="disable and clear the configured source")
    proxy_clear.add_argument(
        "--discard-unreadable-state",
        action="store_true",
        help=(
            "explicitly quarantine and preserve evidence for unreadable daemon "
            "state before a source-less cryptographic clear"
        ),
    )
    proxy_clear.set_defaults(func=cmd_proxy_clear)
    proxy_list = proxy.add_parser(
        "list",
        help="list only nodes present in redacted agent status observations",
    )
    proxy_list.set_defaults(func=cmd_proxy_list)
    proxy_select = proxy.add_parser("select", help="select an observed node")
    proxy_select.add_argument("name", metavar="NAME")
    proxy_select.set_defaults(func=cmd_proxy_select)
    proxy_export = proxy.add_parser(
        "export",
        help="atomically export source bytes to a private mode-0600 file",
    )
    proxy_export.add_argument("--out", required=True, metavar="FILE")
    proxy_export.set_defaults(func=cmd_proxy_export)
    proxy_prepare = proxy.add_parser(
        "prepare",
        help="prepare the digest-pinned proxy engine asset on the Docker engine host",
    )
    proxy_prepare.add_argument("--asset", metavar="FILE")
    proxy_prepare.set_defaults(func=cmd_proxy_prepare)
    proxy_reconcile = proxy.add_parser(
        "reconcile",
        help="converge the persisted proxy desired state (internal up path)",
    )
    proxy_reconcile.set_defaults(func=cmd_proxy_reconcile)

    s = sub.add_parser("camera", help="configure Android-owned camera media")
    camera = s.add_subparsers(required=True)
    camera_status = camera.add_parser("status", help="show camera source and activation status")
    camera_status.add_argument("--check", action="store_true", help="run a fresh ordinary-app capture self-test")
    camera_status.set_defaults(func=cmd_camera_status)
    camera_set = camera.add_parser("set", help="validate, persist, and publish a camera source")
    camera_set.add_argument("kind", choices=["photo", "video"])
    camera_set.add_argument("file", metavar="FILE")
    camera_set.set_defaults(func=cmd_camera_set)
    camera_mode = camera.add_parser("mode", help="set camera rendering mode")
    camera_mode.add_argument("mode", choices=["naturalized", "faithful"])
    camera_mode.set_defaults(func=cmd_camera_mode)
    camera_clear = camera.add_parser("clear", help="clear configured camera sources")
    camera_clear.add_argument("kind", choices=["photo", "video", "all"])
    camera_clear.set_defaults(func=cmd_camera_clear)
    camera_apply = camera.add_parser("apply", help="reconcile persisted camera state")
    camera_apply.set_defaults(func=cmd_camera_apply)

    s = sub.add_parser("root", help="root helper status and commands")
    root = s.add_subparsers(required=True)
    rs = root.add_parser("status")
    rs.set_defaults(func=cmd_root_status)
    re = root.add_parser("exec")
    re.add_argument("command", nargs=argparse.REMAINDER)
    re.set_defaults(func=cmd_root_exec)

    s = sub.add_parser("frida", help="frida-server lifecycle")
    fr = s.add_subparsers(required=True)
    ff = fr.add_parser("fetch")
    ff.add_argument("--version", default="latest")
    ff.add_argument("--arch", default="android-arm64")
    ff.add_argument("--out-dir")
    ff.set_defaults(func=cmd_frida_fetch)
    fi = fr.add_parser("install", help="download and deploy frida-server")
    fi.add_argument("--version", default="latest")
    fi.add_argument("--arch", default="android-arm64")
    fi.add_argument("--out-dir")
    fi.add_argument("--remote-path", default="/data/system/.core/svc.bin")
    fi.set_defaults(func=cmd_frida_install)
    fds = fr.add_parser("deploy-scripts")
    fds.add_argument("--scripts-dir", default="frida/scripts")
    fds.add_argument("--remote-dir", default="/data/local/tmp/xenoid-frida")
    fds.set_defaults(func=cmd_frida_deploy_scripts)
    fls = fr.add_parser("load-script")
    fls.add_argument("package")
    fls.add_argument("script")
    fls.add_argument("--spawn", action="store_true")
    fls.add_argument("--oneshot", action="store_true", help="do not eternalize; hooks unload when the CLI exits (smoke use)")
    fls.set_defaults(func=cmd_frida_load_script)
    fd = fr.add_parser("deploy")
    fd.add_argument("path")
    fd.add_argument("--remote-path", default="/data/system/.core/svc.bin")
    fd.set_defaults(func=cmd_frida_deploy)
    fs = fr.add_parser("start")
    fs.add_argument("--port", type=int, default=None, help="loopback Frida port (default: 27042)")
    fs.add_argument(
        "--random-port",
        action="store_true",
        help="select a random unused loopback port in 20000..45000",
    )
    fs.add_argument(
        "--no-forward",
        dest="host_forward",
        action="store_false",
        default=True,
        help="skip creating a managed host loopback ADB forward",
    )
    fs.set_defaults(func=cmd_frida_start)
    fst = fr.add_parser("stop")
    fst.add_argument(
        "--restart",
        action="store_true",
        help="also purge inspection artifacts and restart the complete runtime",
    )
    fst.set_defaults(func=cmd_frida_stop)
    fstat = fr.add_parser("status")
    fstat.set_defaults(func=cmd_frida_status)

    s = sub.add_parser("profile", help="native profile helper operations")
    prof = s.add_subparsers(required=True)
    pd = prof.add_parser("deploy-helper")
    pd.add_argument("path")
    pd.add_argument("--remote-path", default="/data/local/tmp/xenoid-profile-helper")
    pd.set_defaults(func=cmd_profile_deploy_helper)
    ps = prof.add_parser("status")
    ps.set_defaults(func=cmd_profile_helper_status)
    pe = prof.add_parser("env")
    pe.set_defaults(func=cmd_profile_helper_env)
    pdu = prof.add_parser("dump")
    pdu.set_defaults(func=cmd_profile_helper_dump)

    s = sub.add_parser("device", help="fingerprint and trusted-local keybox operations")
    dev = s.add_subparsers(required=True)
    c = dev.add_parser("collect")
    c.add_argument("--out")
    c.set_defaults(func=cmd_device_collect)
    a = dev.add_parser("apply")
    a.add_argument("profile")
    identity_mode = a.add_mutually_exclusive_group()
    identity_mode.add_argument("--keep-unique", action="store_true")
    identity_mode.add_argument(
        "--instance-identity",
        action="store_true",
        help="converge host-owned stable and boot-scoped instance identity",
    )
    a.add_argument("--generate-frida", action="store_true", help="also generate a Frida profile spoof script")
    a.add_argument("--frida-out")
    a.set_defaults(func=cmd_device_apply)
    gsf = dev.add_parser("generate-service-frida")
    gsf.add_argument("profile")
    gsf.add_argument("--out")
    gsf.add_argument("--keep-unique", action="store_true")
    gsf.set_defaults(func=cmd_device_generate_service_frida)
    gf = dev.add_parser("generate-frida")
    gf.add_argument("profile")
    gf.add_argument("--out")
    gf.add_argument("--keep-unique", action="store_true")
    gf.set_defaults(func=cmd_device_generate_frida)
    st = dev.add_parser("set")
    st.add_argument("field")
    st.add_argument("value")
    st.set_defaults(func=cmd_device_set)
    keybox = dev.add_parser(
        "keybox",
        help="manage the trusted-local KeyMint keybox",
    )
    keybox_sub = keybox.add_subparsers(required=True)
    keybox_set = keybox_sub.add_parser("set")
    keybox_set.add_argument("file", metavar="FILE")
    keybox_set.set_defaults(func=cmd_device_keybox_set)
    keybox_status = keybox_sub.add_parser("status")
    keybox_status.add_argument(
        "--check", action="store_true", help="require a KeyMint ACK for the saved configuration"
    )
    keybox_status.set_defaults(func=cmd_device_keybox_status)
    keybox_clear = keybox_sub.add_parser("clear")
    keybox_clear.set_defaults(func=cmd_device_keybox_clear)
    rg = dev.add_parser(
        "regenerate",
        help=(
            "rotate Android/SIM/boot/filesystem/Bluetooth/device-name/hostname/"
            "DRM/GAID/GSF/SSAID identity in one soft reboot; offline Google "
            "identity disables FCM"
        ),
    )
    rg.add_argument("--dry-run", action="store_true", help="show the rotation plan without changing anything")
    rg.add_argument(
        "--google-identity-mode",
        choices=sorted(GOOGLE_IDENTITY_MODES),
        default=None,
        help="Google rotation mode (new transactions default to offline-seeded; pending transactions retain their recorded mode)",
    )
    rg.set_defaults(func=cmd_device_regenerate)

    s = sub.add_parser("automation", help="automation tasks")
    aut = s.add_subparsers(required=True)
    pplan = aut.add_parser("plan")
    pplan.add_argument("script")
    pplan.set_defaults(func=cmd_automation_plan)
    rh = aut.add_parser("run-host")
    rh.add_argument("script")
    rh.add_argument("--execute", action="store_true", help="execute through daemon API instead of only planning")
    rh.set_defaults(func=cmd_automation_run_host)
    r = aut.add_parser("run")
    r.add_argument("script")
    r.set_defaults(func=cmd_automation_run)
    jobs = aut.add_parser("job", help="start, observe, or cancel asynchronous automation")
    job = jobs.add_subparsers(dest="job_action", required=True)
    jobs.set_defaults(func=cmd_automation_job)
    start = job.add_parser("start")
    start.add_argument("script", metavar="SCRIPT")
    start.add_argument("--name")
    start.add_argument("--timeout-ms", type=int, default=1800000)
    job.add_parser("list")
    for action in ("status", "cancel"):
        job.add_parser(action).add_argument("job_id", metavar="JOB_ID")

    s = sub.add_parser("input", help="low-level input injection through daemon")
    inp = s.add_subparsers(required=True)
    idep = inp.add_parser("deploy")
    idep.add_argument("path")
    idep.add_argument("--remote-path", default="/data/local/tmp/xenoid-input")
    idep.set_defaults(func=cmd_input_deploy)
    it = inp.add_parser("tap")
    it.add_argument("x", type=int)
    it.add_argument("y", type=int)
    it.set_defaults(func=cmd_input_tap)
    isw = inp.add_parser("swipe")
    isw.add_argument("x1", type=int)
    isw.add_argument("y1", type=int)
    isw.add_argument("x2", type=int)
    isw.add_argument("y2", type=int)
    isw.add_argument("duration_ms", type=int, nargs="?", default=300)
    isw.set_defaults(func=cmd_input_swipe)
    il = inp.add_parser("longpress")
    il.add_argument("x", type=int)
    il.add_argument("y", type=int)
    il.add_argument("duration_ms", type=int, nargs="?", default=800)
    il.set_defaults(func=cmd_input_longpress)
    ip = inp.add_parser("pinch")
    ip.add_argument("cx", type=int)
    ip.add_argument("cy", type=int)
    ip.add_argument("start_radius", type=int)
    ip.add_argument("end_radius", type=int)
    ip.add_argument("duration_ms", type=int, nargs="?", default=400)
    ip.set_defaults(func=cmd_input_pinch)
    ik = inp.add_parser("key")
    ik.add_argument("key_code", type=_input_key_code, metavar="KEY", help=", ".join(_INPUT_KEY_CODES))
    ik.set_defaults(func=cmd_input_key)
    itext = inp.add_parser("text")
    itext.add_argument("text")
    itext.set_defaults(func=cmd_input_text)

    s = sub.add_parser("ui", help="inspect or interact with UI nodes")
    ui = s.add_subparsers(required=True)
    ui.add_parser("dump").set_defaults(func=cmd_ui_dump)
    for action, op in (("find", "find"), ("tap", "tap"), ("text", "inputText"), ("wait", "waitFor")):
        command = ui.add_parser(action)
        command.set_defaults(func=cmd_ui_action, ui_op=op)
        if action == "text":
            command.add_argument("input_text", metavar="TEXT")
        if action == "wait":
            command.add_argument("--timeout-ms", type=int, default=5000)
        for attr in _UI_SELECTOR_FIELDS:
            command.add_argument(
                "--" + attr.replace("_", "-"), dest="selector_" + attr,
                type=int if attr == "index" else str,
            )

    s = sub.add_parser("app", help="manage Android applications (excluding control daemon)")
    app = s.add_subparsers(dest="app_action", required=True)
    ai = app.add_parser("install")
    ai.add_argument("path")
    ai.add_argument("--split", action="append", default=[], dest="splits", metavar="APK")
    ai.add_argument("--no-replace", action="store_true")
    ai.add_argument("--grant-permissions", action="store_true")
    ai.set_defaults(func=cmd_app_install)
    au = app.add_parser("uninstall")
    au.add_argument("package")
    au.add_argument("--keep-data", action="store_true")
    au.set_defaults(func=cmd_app_uninstall)
    al = app.add_parser("launch", aliases=["start"])
    al.add_argument("component", metavar="TARGET")
    al.add_argument("--wait", action="store_true")
    al.add_argument("--debug", action="store_true")
    al.set_defaults(func=cmd_app_launch)
    alist = app.add_parser("list")
    alist_scope = alist.add_mutually_exclusive_group()
    alist_scope.add_argument("--third-party", action="store_true")
    alist_scope.add_argument("--system", action="store_true")
    alist.set_defaults(func=cmd_app_list)
    ainfo = app.add_parser("info")
    ainfo.add_argument("package")
    ainfo.set_defaults(func=cmd_app_info)
    aclear = app.add_parser("clear")
    aclear.add_argument("package")
    aclear.set_defaults(func=cmd_app_clear)
    astop = app.add_parser("stop")
    astop.add_argument("package")
    astop.set_defaults(func=cmd_app_stop)
    agrant = app.add_parser("grant")
    agrant.add_argument("package")
    agrant.add_argument("permission")
    agrant.set_defaults(func=cmd_app_grant)
    arevoke = app.add_parser("revoke")
    arevoke.add_argument("package")
    arevoke.add_argument("permission")
    arevoke.set_defaults(func=cmd_app_revoke)

    s = sub.add_parser("logcat", help="read bounded Android logcat or stream with --follow")
    s.add_argument("--package", metavar="PKG")
    s.add_argument("--tag", metavar="TAG")
    s.add_argument("--level", choices=_LOGCAT_LEVELS, default="V")
    s.add_argument("--lines", type=int, default=200)
    s.add_argument("--follow", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_logcat)

    s = sub.add_parser("port", help="manage persistent instance-scoped ADB port forwards and reverses")
    port_sub = s.add_subparsers(dest="port_action", required=True)
    pf = port_sub.add_parser("forward")
    pf.add_argument("local_port", type=int, metavar="LOCAL_PORT")
    pf.add_argument("remote", metavar="REMOTE")
    pf.add_argument("--rebind", action="store_true")
    pf.set_defaults(func=cmd_port)
    pr = port_sub.add_parser("reverse")
    pr.add_argument("guest_port", type=int, metavar="GUEST_PORT")
    pr.add_argument("host_port", metavar="HOST_PORT")
    pr.add_argument("--rebind", action="store_true")
    pr.set_defaults(func=cmd_port)
    prem = port_sub.add_parser("remove")
    prem.add_argument("direction", choices=("forward", "reverse"))
    prem.add_argument("port", type=int)
    prem.set_defaults(func=cmd_port)
    plist = port_sub.add_parser("list")
    plist.set_defaults(func=cmd_port)
    pclear = port_sub.add_parser("clear")
    pclear_scope = pclear.add_mutually_exclusive_group()
    pclear_scope.add_argument("--forwards-only", action="store_true")
    pclear_scope.add_argument("--reverse-only", action="store_true")
    pclear.set_defaults(func=cmd_port)
    prec = port_sub.add_parser("reconcile")
    prec.set_defaults(func=cmd_port)

    s = sub.add_parser("jdwp", help="manage JDWP debug app configuration and debugger sessions")
    jdwp_sub = s.add_subparsers(dest="jdwp_action", required=True)
    jdwp_sub.add_parser("list").set_defaults(func=cmd_jdwp)
    jset = jdwp_sub.add_parser("set", aliases=["set-debug-app"])
    jset.add_argument("package")
    jset.add_argument("--no-wait", action="store_true")
    jset.add_argument("--persistent", action="store_true")
    jset.set_defaults(func=cmd_jdwp)
    jdwp_sub.add_parser("clear", aliases=["clear-debug-app"]).set_defaults(func=cmd_jdwp)
    jatt = jdwp_sub.add_parser("attach")
    jatt.add_argument("target", metavar="PACKAGE_OR_PID")
    jatt.add_argument("--local-port", type=int, required=True, metavar="PORT")
    jatt.add_argument("--wait", action="store_true")
    jatt.set_defaults(func=cmd_jdwp)
    jdet = jdwp_sub.add_parser("detach")
    jdet.add_argument("--session-id")
    jdet.add_argument("--local-port", type=int)
    jdet.add_argument("--keep-debug-app", action="store_true")
    jdet.set_defaults(func=cmd_jdwp)

    s = sub.add_parser("network", help="host-side network conditioning profiles (zero guest footprint)")
    net_sub = s.add_subparsers(dest="network_action", required=True)
    nprof = net_sub.add_parser("profile")
    nprof.add_argument("profile", choices=_NETWORK_PROFILE_CHOICES)
    nprof.add_argument("--delay-ms", type=int, default=None)
    nprof.add_argument("--jitter-ms", type=int, default=None)
    nprof.add_argument("--loss-pct", type=float, default=None)
    nprof.add_argument("--rate-kbps", type=int, default=None)
    nprof.add_argument("--burst-bytes", type=int, default=None)
    nprof.add_argument("--tbf-latency-ms", type=int, default=None)
    nprof.add_argument("--offline", action="store_true")
    nprof.add_argument("--interface", default="auto")
    nprof.set_defaults(func=cmd_network)
    nstat = net_sub.add_parser("status")
    nstat.add_argument("--interface", default="auto")
    nstat.set_defaults(func=cmd_network)
    nclr = net_sub.add_parser("clear")
    nclr.add_argument("--interface", default="auto")
    nclr.set_defaults(func=cmd_network)
    net_sub.add_parser("reconcile").set_defaults(func=cmd_network)

    s = sub.add_parser("test", help="run Android instrumentation test suites")
    test_sub = s.add_subparsers(dest="test_action", required=True)
    tinst = test_sub.add_parser("instrument")
    tinst.add_argument("app_apk", metavar="APP_APK")
    tinst.add_argument("test_apk", metavar="TEST_APK")
    tinst.add_argument("--runner", metavar="COMPONENT")
    tinst.add_argument("--arg", dest="test_args", action="append", default=[], metavar="K=V")
    tinst.add_argument("--snapshot", metavar="NAME")
    tinst.add_argument("--junit-out", metavar="PATH")
    tinst.add_argument("--artifacts-dir", metavar="DIR")
    tinst.add_argument("--timeout", dest="timeout_seconds", type=int, default=600)
    tinst.set_defaults(func=cmd_test_instrument)

    s = sub.add_parser(
        "gc",
        help="reclaim unreferenced Xenoid build objects, old derived images, and stale temp dirs",
    )
    s.add_argument("--dry-run", action="store_true", help="report reclaimable items without deleting")
    s.add_argument(
        "--keep-images",
        type=int,
        default=2,
        help="number of recent unreferenced derived runtime images to retain (default: 2)",
    )
    s.add_argument(
        "--include-fstrim",
        action="store_true",
        help="run engine-host fstrim on Colima backing storage after pruning",
    )
    s.set_defaults(func=cmd_gc)

    s = sub.add_parser("capture", help="zero-footprint host-side packet capture (PCAP)")
    cap_sub = s.add_subparsers(dest="capture_action", required=True)
    cstart = cap_sub.add_parser("start")
    cstart.add_argument("--bpf", default=None)
    cstart.add_argument("--filter", default=None)
    cstart.add_argument(
        "--duration-sec",
        type=int,
        default=60,
        help=f"maximum capture duration in seconds (1..{MAX_CAPTURE_DURATION_SECONDS})",
    )
    cstart.add_argument(
        "--max-mb",
        type=int,
        default=64,
        help=f"maximum capture size in MiB (1..{MAX_CAPTURE_MB})",
    )
    cstart.add_argument("--interface", default="auto")
    cstart.set_defaults(func=cmd_capture)
    cstop = cap_sub.add_parser("stop")
    cstop.add_argument("--capture-id", default=None)
    cstop.add_argument("--out", metavar="FILE.pcap", default=None)
    cstop.add_argument("--purge", action="store_true")
    cstop.add_argument("--keep-engine", action="store_true")
    cstop.set_defaults(func=cmd_capture)
    cap_sub.add_parser("status").set_defaults(func=cmd_capture)
    cpurge = cap_sub.add_parser("purge")
    cpurge.add_argument("--capture-id", default=None)
    cpurge.set_defaults(func=cmd_capture)

    s = sub.add_parser("inspect", help="reversible security inspection session and system CA overlay")
    insp_sub = s.add_subparsers(dest="inspect_action", required=True)
    insp_sub.add_parser("status").set_defaults(func=cmd_inspect)
    icai = insp_sub.add_parser("ca-install")
    icai.add_argument("cert", metavar="CERT.pem")
    icai.add_argument("--no-propagate", action="store_true")
    icai.set_defaults(func=cmd_inspect)
    insp_sub.add_parser("ca-list").set_defaults(func=cmd_inspect)
    icac = insp_sub.add_parser("ca-clear")
    icac.add_argument("--cert", default=None, metavar="ID_OR_SHA256")
    icac.add_argument("--restart", action="store_true")
    icac.set_defaults(func=cmd_inspect)
    insp_sub.add_parser("cleanup").set_defaults(func=cmd_inspect)
    s = sub.add_parser("hide", help="environment hiding policy")
    hid = s.add_subparsers(required=True)
    hd = hid.add_parser("deploy")
    hd.add_argument("path")
    hd.add_argument("--remote-path", default="/data/local/tmp/xenoid-hide-helper")
    hd.set_defaults(func=cmd_hide_deploy)
    hs = hid.add_parser("status")
    hs.set_defaults(func=cmd_hide_status)
    hos = hid.add_parser("overlay-status")
    hos.set_defaults(func=cmd_hide_overlay_status)
    hco = hid.add_parser("cleanup-overlay")
    hco.set_defaults(func=cmd_hide_cleanup_overlay)
    hov = hid.add_parser("deploy-overlay")
    hov.add_argument("path", nargs="?", default="native/xenoid-hide/xenoid-overlay-x86_64")
    hov.add_argument("--remote-path", default="/data/local/tmp/xenoid-overlay-helper")
    hov.set_defaults(func=cmd_hide_deploy_overlay)
    ha = hid.add_parser("apply")
    ha.add_argument("policy", nargs="?")
    ha.set_defaults(func=cmd_hide_apply)


    s = sub.add_parser("ebpf", help="engine-host shared kmod/eBPF protection")
    eb = s.add_subparsers(required=True)
    eb_build = eb.add_parser(
        "build",
        help="build and validate shared protection replacements without loading",
    )
    eb_build.set_defaults(func=cmd_ebpf_build)
    eb_load = eb.add_parser("load", help="converge shared engine-host protection")
    eb_load.set_defaults(func=cmd_ebpf_action, ebpf_action="load")
    eb_status = eb.add_parser("status", help="show safe shared protection status")
    eb_status.set_defaults(func=cmd_ebpf_action, ebpf_action="status")
    eb_smoke = eb.add_parser(
        "smoke",
        help="run fresh target-engine host and Android UID protection proofs",
    )
    eb_smoke.set_defaults(func=cmd_ebpf_action, ebpf_action="smoke")
    eb_unload = eb.add_parser(
        "unload",
        help="maintenance-only eBPF unload with no active Xenoid runtimes",
    )
    eb_unload.add_argument(
        "--maintenance",
        action="store_true",
        help="acknowledge engine-host maintenance",
    )
    eb_unload.set_defaults(func=cmd_ebpf_action, ebpf_action="unload")


    s = sub.add_parser("netctl", help="low-level rtnetlink network identity helper")
    net = s.add_subparsers(required=True)
    nd = net.add_parser("deploy")
    nd.add_argument("path", nargs="?", default="native/xenoid-netctl/xenoid-netctl-x86_64")
    nd.add_argument("--remote-path", default="/data/local/tmp/xenoid-netctl")
    nd.set_defaults(func=cmd_netctl_deploy)
    ns = net.add_parser("status")
    ns.add_argument("--ifname", default="rmnet_data0")
    ns.set_defaults(func=cmd_netctl_status)
    nm = net.add_parser("set-mac")
    nm.add_argument("mac")
    nm.add_argument("--ifname", default="rmnet_data0")
    nm.set_defaults(func=cmd_netctl_set_mac)


    s = sub.add_parser("ota", help="OTA operations")
    ota = s.add_subparsers(required=True)
    om = ota.add_parser("make")
    om.add_argument("--version", default=__version__)
    om.add_argument("--channel", default=DEFAULT_OTA_CHANNEL)
    om.add_argument("--min-runtime-schema", type=int, default=DEFAULT_MIN_RUNTIME_SCHEMA)
    om.add_argument("--signing-key-file", metavar="PATH", help="sign with an Ed25519 key file")
    om.set_defaults(func=cmd_ota_make)
    oi = ota.add_parser("install-bundle")
    oi.add_argument("bundle")
    oi.add_argument("--pubkey", metavar="BASE64", help="verify using this Ed25519 public key")
    oi.add_argument("--require-signature", action="store_true")
    oi.set_defaults(func=cmd_ota_install_bundle)
    oc = ota.add_parser("check")
    oc.set_defaults(func=cmd_ota_check)
    oa = ota.add_parser("apply")
    oa.add_argument("--channel", default=DEFAULT_OTA_CHANNEL)
    oa.set_defaults(func=cmd_ota_apply)

    s = sub.add_parser("mcp-config", help="print MCP server config")
    s.set_defaults(func=cmd_mcp_config)
    return p


_READ_ONLY_INSTANCE_COMMANDS = frozenset({
    "cmd_doctor",
    "cmd_config_show",
    "cmd_google_services_status",
    "cmd_google_services_registry",
    "cmd_logs",
    "cmd_view",
    "cmd_screenshot",
    "cmd_ui_dump",
    "cmd_status",
    "cmd_daemon_health",
    "cmd_location_list",
    "cmd_location_status",
    "cmd_automation_plan",
    "cmd_ota_check",
    "cmd_hide_overlay_status",
    "cmd_mcp_config",
    "cmd_app_list",
    "cmd_app_info",
    "cmd_logcat",
})


def _command_mutates_instance(args: argparse.Namespace) -> bool:
    """Fail closed: every resolved command is serialized unless proven read-only."""

    if not hasattr(args, "context"):
        return False
    handler_name = getattr(getattr(args, "func", None), "__name__", "")
    if handler_name in _READ_ONLY_INSTANCE_COMMANDS:
        return False
    if handler_name == "cmd_ui_action" and args.ui_op in _UI_READ_ACTIONS:
        return False
    if handler_name == "cmd_automation_job" and args.job_action in {"list", "status"}:
        return False
    if handler_name == "cmd_snapshot" and args.snapshot_action == "list":
        return False
    if handler_name == "cmd_port" and args.port_action == "list":
        return False
    if handler_name == "cmd_jdwp" and args.jdwp_action == "list":
        return False
    if handler_name == "cmd_network" and args.network_action == "status":
        return False
    if handler_name == "cmd_capture" and args.capture_action == "status":
        return False
    if handler_name == "cmd_inspect" and args.inspect_action in {"status", "ca-list"}:
        return False
    if handler_name == "cmd_gc":
        return False
    if handler_name in {"cmd_up", "cmd_delete"} and bool(getattr(args, "dry_run", False)):
        return False
    if handler_name in {"cmd_proxy_status", "cmd_device_keybox_status"} and not getattr(
        args, "check", False
    ):
        return False
    if (
        handler_name == "cmd_ebpf_action"
        and getattr(args, "ebpf_action", None) in {"status", "smoke"}
    ):
        return False
    return True


def _refresh_instance_under_lock(args: argparse.Namespace) -> None:
    initial_id = args.context.instance_id
    context, config, lease = resolve_instance(
        args.instance_name,
        project_root=args.project_root,
    )
    expected_id = os.environ.get(EXPECTED_INSTANCE_ID_ENV) or initial_id
    if context.instance_id != initial_id or context.instance_id != expected_id:
        raise InstanceError(
            "instance_identity_mismatch",
            "instance identity changed during an operation",
        )
    args.context, args.config, args.lease = context, config, lease




def _reject_unrelated_regeneration_mutation(args: argparse.Namespace) -> Optional[dict[str, Any]]:
    handler = getattr(getattr(args, "func", None), "__name__", "")
    if handler in {"cmd_up", "cmd_device_regenerate", "cmd_delete"}:
        return None
    try:
        state = RegenerationJournal(args.context).load()
    except IdentityError as exc:
        # Legacy/malformed journals still produce the canonical v3 envelope
        # for unrelated mutators, not a bare identity error.
        return _regeneration_exception_result(args.context, exc)
    if state is None:
        return None
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "error": "device_regeneration_pending",
        "phase": state["phase"],
        "transactionId": state["transactionId"],
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.project_root = resolve_project_root()
        args.instance_name = select_instance_name(args.instance)
        unresolved = args.top_command in {
            "build",
            "console",
            "fleet",
            "gc",
            "init",
            "install-runtime",
            "package-release",
            "verify-release",
        }
        listing = args.top_command == "instance" and args.instance_command == "list"
        project_view = args.top_command == "view" and args.web
        if not unresolved and not listing and not project_view:
            args.context, args.config, args.lease = resolve_instance(
                args.instance_name,
                project_root=args.project_root,
            )
        expected_instance_id = os.environ.get(EXPECTED_INSTANCE_ID_ENV)
        if expected_instance_id:
            expected_context = (
                args.context
                if hasattr(args, "context")
                else resolve_instance(
                    args.instance_name,
                    project_root=args.project_root,
                )[0]
            )
            if expected_context.instance_id != expected_instance_id:
                raise InstanceError(
                    "instance_identity_mismatch",
                    "instance identity changed during an operation",
                )
        if _command_mutates_instance(args):
            with cli_operation_lock(args):
                _refresh_instance_under_lock(args)
                args._operation_lock_held = True
                blocked = _reject_unrelated_regeneration_mutation(args)
                if blocked is not None:
                    print_json(blocked)
                    return 1
                if not bool(getattr(args, "dry_run", False)):
                    manager = runtime(args)
                    if args.top_command not in {"up", "snapshot", "storage"}:
                        SnapshotStore.assert_runtime_mutation_allowed(manager)
                    manager.migrate_legacy_token_state()
                return int(args.func(args))
        return int(args.func(args))
    except InstanceError as exc:
        print_json(exc.as_dict())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
