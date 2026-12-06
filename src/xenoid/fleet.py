"""Multi-instance fleet orchestration for Xenoid."""

from __future__ import annotations

import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence, Union

from .backend import RuntimeManager
from .cellular import CellularError
from .config import (
    InstanceContext,
    InstanceError,
    InstanceLease,
    XenoidConfig,
    list_instances,
    resolve_instance,
    resolve_project_root,
    validate_instance_name,
)
from .convergence import ConvergenceExecutor
from .daemon_client import DaemonClient
from .location import LocationError, LocationStateStore, normalize_country, public_summary
from .operation_lock import instance_operation_lock
from .storage import StorageError


FLEET_SCHEMA = "dev.xenoid.fleet/v1"
DEFAULT_CONCURRENCY = 4
MAX_CONCURRENCY = 8
MIN_ENGINE_AVAILABLE_MIB = 1024
MAX_INLINE_SCRIPT_BYTES = 512 * 1024

FLEET_ACTIONS = frozenset(
    {"status", "up", "stop", "install", "location", "run", "snapshot"}
)
SNAPSHOT_OPERATIONS = frozenset({"create", "list", "restore", "delete"})

_SNAPSHOT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_GUEST_APK_PREFIXES = ("/data/", "/sdcard/", "/storage/", "/mnt/")
_MEMINFO_LINE_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+([0-9]+)\s*kB$", re.MULTILINE)


class FleetError(RuntimeError):
    """Stable, structured fleet orchestration error."""

    def __init__(self, code: str, message: Optional[str] = None) -> None:
        self.code = code
        super().__init__(message or code)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": False, "schema": FLEET_SCHEMA, "error": self.code}


@dataclass(frozen=True)
class FleetTarget:
    instance_name: str
    instance_id: str
    context: InstanceContext
    config: XenoidConfig
    lease: InstanceLease

_TargetInput = Optional[
    Union[str, Sequence[Union[str, FleetTarget]], Iterable[Union[str, FleetTarget]]]
]


def _parse_meminfo_available_mib(raw: str) -> Optional[float]:
    values: dict[str, int] = {}
    for key, number in _MEMINFO_LINE_RE.findall(raw):
        values[key] = int(number)
    kib = values.get("MemAvailable")
    if kib is None:
        kib = values.get("MemFree")
    if kib is None:
        return None
    return kib / 1024.0


def _extract_available_mib(report: Any) -> Optional[float]:
    if isinstance(report, (int, float)) and not isinstance(report, bool):
        return float(report)
    if isinstance(report, str):
        return _parse_meminfo_available_mib(report)
    if not isinstance(report, Mapping):
        return None
    for key in ("availableMiB", "available_mib"):
        val = report.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return float(val)
    engine_host = report.get("engineHost")
    if isinstance(engine_host, Mapping):
        for key in ("availableMiB", "available_mib"):
            val = engine_host.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return float(val)
        for key in ("availableBytes", "available_bytes"):
            val = engine_host.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return float(val) / (1024.0 * 1024.0)
    for key in ("availableBytes", "available_bytes"):
        val = report.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return float(val) / (1024.0 * 1024.0)
    meminfo = report.get("meminfo")
    if isinstance(meminfo, str):
        return _parse_meminfo_available_mib(meminfo)
    return None


def _default_memory_status(manager: Any) -> dict[str, Any]:
    runtime_mem = getattr(manager, "runtime_memory_status", None)
    if callable(runtime_mem):
        report = runtime_mem()
        if isinstance(report, Mapping) and _extract_available_mib(report) is not None:
            return dict(report)
    engine_shell = getattr(manager, "_engine_host_shell", None)
    if callable(engine_shell):
        probe = engine_shell("cat /proc/meminfo", timeout=10)
        if getattr(probe, "returncode", 1) == 0:
            mib = _parse_meminfo_available_mib(str(getattr(probe, "stdout", "") or ""))
            if mib is not None:
                return {"ok": True, "availableMiB": mib}
    proc_meminfo = Path("/proc/meminfo")
    if proc_meminfo.is_file():
        try:
            mib = _parse_meminfo_available_mib(
                proc_meminfo.read_text(encoding="utf-8", errors="replace")
            )
            if mib is not None:
                return {"ok": True, "availableMiB": mib}
        except OSError:
            pass
    return {"ok": False, "probeError": "engine_memory_unavailable"}


def _is_target_running(manager: Any) -> bool:
    observe_env = getattr(manager, "observe_runtime_envelope", None)
    if callable(observe_env):
        try:
            envelope = observe_env()
        except Exception:
            envelope = None
        if isinstance(envelope, Mapping):
            if envelope.get("running") is True or envelope.get("state") == "running":
                return True
            runtime = envelope.get("runtime")
            if isinstance(runtime, Mapping) and runtime.get("state") == "running":
                return True
            if envelope.get("state") in {"absent", "stopped", "exited", "created"}:
                return False
            if isinstance(runtime, Mapping) and runtime.get("state") in {
                "absent",
                "stopped",
                "exited",
                "created",
            }:
                return False
    is_running_fn = getattr(manager, "is_running", None)
    if callable(is_running_fn):
        try:
            return bool(is_running_fn())
        except Exception:
            pass
    owned_record = getattr(manager, "_owned_container_record", None)
    if callable(owned_record):
        try:
            container, _ = owned_record()
            if isinstance(container, Mapping):
                state = container.get("State")
                return isinstance(state, Mapping) and state.get("Running") is True
            return False
        except Exception:
            pass
    status_fn = getattr(manager, "status", None)
    if callable(status_fn):
        try:
            st = status_fn()
        except Exception:
            return False
        if isinstance(st, Mapping):
            if st.get("running") is True or st.get("state") == "running":
                return True
            runtime = st.get("runtime")
            if isinstance(runtime, Mapping) and runtime.get("state") == "running":
                return True
    return False


def _extract_error_code(payload: Any, fallback: str) -> str:
    if isinstance(payload, Mapping):
        err = payload.get("error")
        if isinstance(err, str) and err.strip():
            return err.strip()
        code = payload.get("errorCode")
        if isinstance(code, str) and code.strip():
            return code.strip()
    return fallback


def _default_daemon_factory(
    context: InstanceContext,
    lease: InstanceLease,
    manager: Any,
) -> DaemonClient:
    docker_cmd_fn = getattr(manager, "docker_base_cmd", None)
    docker_cmd = docker_cmd_fn() if callable(docker_cmd_fn) else ["docker"]
    return DaemonClient(context, lease, docker_cmd)


class FleetOrchestrator:
    """Bounded concurrent orchestrator across initialized Xenoid instances."""

    def __init__(
        self,
        project_root: Optional[Union[str, Path]] = None,
        *,
        state_home: Optional[Union[str, Path]] = None,
        env: Optional[Mapping[str, str]] = None,
        manager_factory: Optional[
            Callable[[InstanceContext, XenoidConfig, InstanceLease], Any]
        ] = None,
        daemon_factory: Optional[
            Callable[[InstanceContext, InstanceLease, Any], Any]
        ] = None,
        executor_factory: Optional[Callable[[Any], Any]] = None,
        memory_checker: Optional[Callable[[Any], Any]] = None,
        mutation_guard: Optional[Callable[[FleetTarget, Any, str], None]] = None,
        concurrency: int = DEFAULT_CONCURRENCY,
        operation_lock_timeout_seconds: Optional[float] = None,
    ) -> None:
        if isinstance(concurrency, bool) or not isinstance(concurrency, int):
            raise FleetError("invalid_concurrency", "concurrency must be an integer")
        self.concurrency = max(1, min(concurrency, MAX_CONCURRENCY))
        self.project_root = resolve_project_root(project_root, env)
        self.state_home = Path(state_home) if state_home is not None else None
        self.env = env
        self._manager_factory = manager_factory or (
            lambda ctx, cfg, lease: RuntimeManager(ctx, cfg, lease)
        )
        self._daemon_factory = daemon_factory or _default_daemon_factory
        self._executor_factory = executor_factory or (
            lambda manager: ConvergenceExecutor(manager)
        )
        self._memory_checker = memory_checker
        self._mutation_guard = mutation_guard
        self._operation_lock_timeout_seconds = operation_lock_timeout_seconds
        self._memory_gate_lock = threading.Lock()

    def _validate_pinned_target(self, target: FleetTarget) -> FleetTarget:
        try:
            validate_instance_name(target.instance_name)
        except InstanceError as exc:
            raise FleetError("invalid_instance_name", str(exc)) from exc
        if (
            target.context.instance_name != target.instance_name
            or target.config.instance_name != target.instance_name
            or target.lease.instance_name != target.instance_name
            or target.context.instance_id != target.instance_id
            or target.config.instance_id != target.instance_id
            or target.lease.instance_id != target.instance_id
            or target.context.project_root != self.project_root
        ):
            raise FleetError(
                "instance_identity_mismatch",
                f"pinned target {target.instance_name} has inconsistent identity",
            )
        if (
            self.state_home is not None
            and target.context.registry_root != self.state_home.expanduser().resolve()
        ):
            raise FleetError(
                "instance_identity_mismatch",
                f"pinned target {target.instance_name} belongs to another state home",
            )
        return target

    def resolve_targets(
        self,
        instances: _TargetInput = None,
        all_instances: bool = False,
    ) -> list[FleetTarget]:
        """Resolve explicit instance names/pinned targets or all initialized instances."""
        explicit_items: Optional[list[Union[str, FleetTarget]]] = None
        has_explicit = instances is not None and (
            (isinstance(instances, str) and instances != "")
            or (not isinstance(instances, str))
        )
        if all_instances and has_explicit:
            if isinstance(instances, str):
                if instances.strip():
                    raise FleetError(
                        "ambiguous_targets",
                        "cannot combine explicit instances with all_instances",
                    )
            else:
                explicit_items = list(instances)
                if explicit_items:
                    raise FleetError(
                        "ambiguous_targets",
                        "cannot combine explicit instances with all_instances",
                    )
                instances = None

        requested: list[Union[str, FleetTarget]] = []
        if all_instances:
            rows = list_instances(
                project_root=self.project_root,
                state_home=self.state_home,
                env=self.env,
            )
            names: list[str] = []
            for row in rows:
                name = row.get("instanceName")
                if not isinstance(name, str) or not name:
                    continue
                if row.get("ok") is False:
                    raise FleetError(
                        str(row.get("error") or "instance_invalid"),
                        f"instance {name} is invalid",
                    )
                names.append(name)
            names.sort()
            if not names:
                raise FleetError(
                    "no_instances_initialized", "no initialized instances found"
                )
            requested.extend(names)
        else:
            if instances is None:
                raise FleetError(
                    "no_targets_selected", "specify instances or all_instances=True"
                )
            raw_items: list[Union[str, FleetTarget]]
            if isinstance(instances, str):
                if not instances.strip():
                    raise FleetError(
                        "no_targets_selected", "instance target list is empty"
                    )
                raw_items = [part.strip() for part in instances.split(",")]
            else:
                raw_items = (
                    explicit_items if explicit_items is not None else list(instances)
                )
            if not raw_items:
                raise FleetError(
                    "no_targets_selected", "instance target list is empty"
                )
            seen: set[str] = set()
            for entry in raw_items:
                if isinstance(entry, FleetTarget):
                    validated = self._validate_pinned_target(entry)
                    name = validated.instance_name
                    if name in seen:
                        raise FleetError(
                            "duplicate_instance_target",
                            f"duplicate instance target: {name}",
                        )
                    seen.add(name)
                    requested.append(validated)
                    continue
                if not isinstance(entry, str):
                    raise FleetError(
                        "invalid_instance_name", "instance name must be a string"
                    )
                raw_name = entry.strip()
                if not raw_name:
                    raise FleetError(
                        "invalid_instance_name", "empty instance name in target list"
                    )
                try:
                    validate_instance_name(raw_name)
                except InstanceError as exc:
                    raise FleetError("invalid_instance_name", str(exc)) from exc
                if raw_name in seen:
                    raise FleetError(
                        "duplicate_instance_target",
                        f"duplicate instance target: {raw_name}",
                    )
                seen.add(raw_name)
                requested.append(raw_name)

        targets: list[FleetTarget] = []
        for item in requested:
            if isinstance(item, FleetTarget):
                targets.append(item)
                continue
            try:
                context, config, lease = resolve_instance(
                    item,
                    project_root=self.project_root,
                    state_home=self.state_home,
                    env=self.env,
                    migrate_legacy=False,
                )
            except InstanceError as exc:
                code = (
                    "unknown_instance"
                    if exc.code == "instance_not_initialized"
                    else exc.code
                )
                raise FleetError(code, str(exc)) from exc
            targets.append(
                FleetTarget(
                    instance_name=context.instance_name,
                    instance_id=context.instance_id,
                    context=context,
                    config=config,
                    lease=lease,
                )
            )
        return targets

    def _make_manager(self, target: FleetTarget) -> Any:
        return self._manager_factory(target.context, target.config, target.lease)

    def _make_daemon(self, target: FleetTarget, manager: Any) -> Any:
        return self._daemon_factory(target.context, target.lease, manager)

    def _verify_pinned_target_locked(self, target: FleetTarget) -> None:
        try:
            current_context, current_config, current_lease = resolve_instance(
                target.instance_name,
                project_root=self.project_root,
                state_home=self.state_home,
                env=self.env,
                migrate_legacy=False,
            )
        except (InstanceError, OSError) as exc:
            raise FleetError(
                "instance_not_available",
                f"instance {target.instance_name} is no longer available",
            ) from exc
        if (
            current_context != target.context
            or current_lease != target.lease
            or current_config != target.config
        ):
            raise FleetError(
                "instance_not_available",
                f"instance {target.instance_name} binding changed before lock acquisition",
            )

    @contextmanager
    def _locked_instance(
        self,
        target: FleetTarget,
        manager: Any,
        *,
        action: Optional[str] = None,
    ) -> Iterator[None]:
        state_root = Path(target.context.state_root)
        if state_root.is_symlink() or not state_root.is_dir():
            raise FleetError(
                "instance_not_available",
                f"instance {target.instance_name} is no longer available",
            )
        with instance_operation_lock(
            state_root,
            timeout_seconds=self._operation_lock_timeout_seconds,
        ):
            self._verify_pinned_target_locked(target)
            had_attr = hasattr(manager, "operation_lock_held")
            previous = getattr(manager, "operation_lock_held", False)
            if had_attr:
                manager.operation_lock_held = True
            try:
                if action is not None and self._mutation_guard is not None:
                    self._mutation_guard(target, manager, action)
                yield
            finally:
                if had_attr:
                    manager.operation_lock_held = previous

    def _check_memory_headroom(self, manager: Any) -> None:
        checker = self._memory_checker or _default_memory_status
        report = checker(manager)
        available_mib = _extract_available_mib(report)
        if available_mib is not None and available_mib < MIN_ENGINE_AVAILABLE_MIB:
            raise FleetError(
                "engine_memory_pressure",
                f"engine available memory {available_mib:.1f} MiB is below {MIN_ENGINE_AVAILABLE_MIB} MiB",
            )

    def _execute(
        self,
        action: str,
        targets: Sequence[FleetTarget],
        worker: Callable[[FleetTarget], Mapping[str, Any]],
    ) -> dict[str, Any]:
        if action not in FLEET_ACTIONS:
            raise FleetError("unsupported_fleet_action", f"unsupported action: {action}")
        worker_count = max(1, min(self.concurrency, MAX_CONCURRENCY, len(targets)))

        def run_one(target: FleetTarget) -> dict[str, Any]:
            started = time.monotonic()
            try:
                payload = worker(target)
                elapsed_ms = int(round((time.monotonic() - started) * 1000.0))
                if not isinstance(payload, Mapping):
                    return {
                        "instance": target.instance_name,
                        "instanceId": target.instance_id,
                        "ok": False,
                        "durationMs": elapsed_ms,
                        "error": f"fleet_{action}_invalid_result",
                    }
                if payload.get("ok") is False:
                    return {
                        "instance": target.instance_name,
                        "instanceId": target.instance_id,
                        "ok": False,
                        "durationMs": elapsed_ms,
                        "error": _extract_error_code(payload, f"fleet_{action}_failed"),
                    }
                return {
                    "instance": target.instance_name,
                    "instanceId": target.instance_id,
                    "ok": True,
                    "durationMs": elapsed_ms,
                    "result": dict(payload),
                }
            except (
                FleetError,
                InstanceError,
                LocationError,
                CellularError,
                StorageError,
            ) as exc:
                elapsed_ms = int(round((time.monotonic() - started) * 1000.0))
                return {
                    "instance": target.instance_name,
                    "instanceId": target.instance_id,
                    "ok": False,
                    "durationMs": elapsed_ms,
                    "error": exc.code,
                }
            except Exception as exc:
                elapsed_ms = int(round((time.monotonic() - started) * 1000.0))
                code = getattr(exc, "code", None)
                error_code = (
                    code
                    if isinstance(code, str) and code.strip()
                    else f"fleet_{action}_failed"
                )
                return {
                    "instance": target.instance_name,
                    "instanceId": target.instance_id,
                    "ok": False,
                    "durationMs": elapsed_ms,
                    "error": error_code,
                }

        results: list[dict[str, Any]] = [{} for _ in range(len(targets))]
        with ThreadPoolExecutor(
            max_workers=worker_count,
            thread_name_prefix="xenoid-fleet",
        ) as pool:
            futures = [
                (index, pool.submit(run_one, target))
                for index, target in enumerate(targets)
            ]
            for index, future in futures:
                results[index] = future.result()

        succeeded = sum(1 for item in results if item.get("ok") is True)
        failed = len(results) - succeeded
        return {
            "ok": failed == 0,
            "schema": FLEET_SCHEMA,
            "action": action,
            "summary": {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
            },
            "results": results,
        }

    def status(
        self,
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
    ) -> dict[str, Any]:
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            return manager.status()

        return self._execute("status", targets, _worker)

    def up(
        self,
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
        skip_build: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            already_running = _is_target_running(manager)
            if not already_running:
                with self._memory_gate_lock:
                    self._check_memory_headroom(manager)
            with self._locked_instance(target, manager, action="up"):
                executor = self._executor_factory(manager)
                return executor.run(skip_build=skip_build, dry_run=dry_run)

        return self._execute("up", targets, _worker)

    def stop(
        self,
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
    ) -> dict[str, Any]:
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            with self._locked_instance(target, manager, action="stop"):
                return manager.stop()

        return self._execute("stop", targets, _worker)

    def install(
        self,
        apk_path: Union[str, Path],
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(apk_path, (str, Path)) or not str(apk_path).strip():
            raise FleetError("apk_path_required", "apk path is required")
        raw_path = str(apk_path).strip()
        host_candidate = Path(raw_path).expanduser()
        is_host_file = host_candidate.is_file()
        if not is_host_file and not raw_path.startswith(_GUEST_APK_PREFIXES):
            raise FleetError("apk_not_found", f"APK file not found: {raw_path}")
        resolved_host = host_candidate.resolve() if is_host_file else None
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            with self._locked_instance(target, manager, action="install"):
                daemon = self._make_daemon(target, manager)
                if resolved_host is not None:
                    remote_path = f"/data/local/tmp/.apk-fleet-{secrets.token_hex(16)}.apk"
                    upload = manager.adb(["push", str(resolved_host), remote_path])
                    if not isinstance(upload, Mapping) or upload.get("ok") is not True:
                        return {
                            "ok": False,
                            "error": _extract_error_code(upload, "apk_upload_failed"),
                        }
                    try:
                        result = daemon.app_install(remote_path)
                    finally:
                        try:
                            manager.adb(["shell", "rm", "-f", remote_path])
                        except Exception:
                            pass
                    return result
                return daemon.app_install(raw_path)

        return self._execute("install", targets, _worker)

    def location(
        self,
        country_code: str,
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
        converge: bool = True,
    ) -> dict[str, Any]:
        try:
            normalized = normalize_country(country_code)
        except (LocationError, CellularError) as exc:
            raise FleetError(exc.code, str(exc)) from exc
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            with self._locked_instance(target, manager, action="location"):
                custom_setter = getattr(manager, "set_location", None)
                if callable(custom_setter):
                    return custom_setter(normalized, converge=converge)
                store = LocationStateStore(
                    target.context.state_root,
                    target.config.network_dns_servers,
                )
                store.ensure(target.context.instance_id, normalized)
                store.set_desired(normalized)
                running = _is_target_running(manager)
                if not running or not converge:
                    return {
                        "ok": True,
                        "pending": True,
                        "country": normalized,
                        "host": public_summary(store.load()),
                    }
                executor = self._executor_factory(manager)
                converged = executor.run(skip_build=True)
                if not isinstance(converged, Mapping) or converged.get("ok") is not True:
                    return {
                        "ok": False,
                        "error": _extract_error_code(
                            converged, "location_convergence_failed"
                        ),
                    }
                return {
                    "ok": True,
                    "pending": False,
                    "country": normalized,
                    "host": public_summary(store.load()),
                    "convergence": converged,
                }

        return self._execute("location", targets, _worker)

    def run(
        self,
        *,
        script: Optional[str] = None,
        script_path: Optional[Union[str, Path]] = None,
        name: Optional[str] = None,
        instances: _TargetInput = None,
        all_instances: bool = False,
        timeout_seconds: float = 35.0,
    ) -> dict[str, Any]:
        if script is not None and script_path is not None:
            raise FleetError(
                "ambiguous_script_source",
                "specify either inline script or script_path, not both",
            )
        if script_path is not None:
            resolved_path = Path(script_path).expanduser()
            if not resolved_path.is_file():
                raise FleetError("script_not_found", f"script not found: {script_path}")
            try:
                raw_bytes = resolved_path.read_bytes()
            except OSError as exc:
                raise FleetError("script_unreadable", str(exc)) from exc
            if len(raw_bytes) > MAX_INLINE_SCRIPT_BYTES:
                raise FleetError("script_too_large", "automation script exceeds limit")
            try:
                source = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise FleetError("script_invalid_encoding", str(exc)) from exc
            script_name = name or resolved_path.name
        elif script is not None:
            if not isinstance(script, str) or not script.strip():
                raise FleetError("script_empty", "inline script must not be empty")
            if len(script.encode("utf-8")) > MAX_INLINE_SCRIPT_BYTES:
                raise FleetError("script_too_large", "automation script exceeds limit")
            source = script
            script_name = name or "fleet-inline.js"
        else:
            raise FleetError("script_required", "script or script_path is required")

        if not source.strip():
            raise FleetError("script_empty", "automation script must not be empty")

        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            with self._locked_instance(target, manager, action="run"):
                daemon = self._make_daemon(target, manager)
                run_inline = getattr(daemon, "run_automation_script", None)
                if callable(run_inline):
                    return run_inline(source, name=script_name)
                request_fn = getattr(daemon, "request", None)
                if callable(request_fn):
                    return request_fn(
                        "POST",
                        "/automation/run",
                        {"language": "js", "script": source, "name": script_name},
                        timeout=timeout_seconds,
                    )
                if script_path is not None and callable(
                    getattr(daemon, "run_automation", None)
                ):
                    return daemon.run_automation(script_path)
                raise FleetError(
                    "automation_unsupported",
                    "daemon client does not support automation execution",
                )

        return self._execute("run", targets, _worker)

    def snapshot(
        self,
        operation: str,
        *,
        name: Optional[str] = None,
        description: str = "",
        instances: _TargetInput = None,
        all_instances: bool = False,
    ) -> dict[str, Any]:
        if operation not in SNAPSHOT_OPERATIONS:
            raise FleetError(
                "invalid_snapshot_operation",
                f"unsupported snapshot operation: {operation}",
            )
        if operation in {"create", "restore", "delete"}:
            if not isinstance(name, str) or _SNAPSHOT_NAME_RE.fullmatch(name) is None:
                raise FleetError(
                    "invalid_snapshot_name",
                    "snapshot name must match ^[a-z0-9][a-z0-9._-]{0,62}$",
                )
        targets = self.resolve_targets(instances=instances, all_instances=all_instances)

        def _worker(target: FleetTarget) -> Mapping[str, Any]:
            manager = self._make_manager(target)
            if operation == "list":
                fn = getattr(manager, "snapshot_list", None)
                if not callable(fn):
                    raise FleetError("snapshot_unsupported")
                return fn()
            with self._locked_instance(target, manager, action="snapshot"):
                if operation == "create":
                    fn = getattr(manager, "snapshot_create", None)
                    if not callable(fn):
                        raise FleetError("snapshot_unsupported")
                    return fn(name, description=description)
                if operation == "restore":
                    fn = getattr(manager, "snapshot_restore", None)
                    if not callable(fn):
                        raise FleetError("snapshot_unsupported")
                    return fn(name)
                fn = getattr(manager, "snapshot_delete", None)
                if not callable(fn):
                    raise FleetError("snapshot_unsupported")
                return fn(name)

        return self._execute("snapshot", targets, _worker)

    def run_action(
        self,
        action: str,
        *,
        instances: _TargetInput = None,
        all_instances: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Dispatch a named fleet action cleanly for CLI and MCP callers."""
        if action not in FLEET_ACTIONS:
            raise FleetError("unsupported_fleet_action", f"unsupported action: {action}")
        if action == "status":
            return self.status(instances=instances, all_instances=all_instances)
        if action == "up":
            return self.up(
                instances=instances,
                all_instances=all_instances,
                skip_build=bool(kwargs.get("skip_build", False)),
                dry_run=bool(kwargs.get("dry_run", False)),
            )
        if action == "stop":
            return self.stop(instances=instances, all_instances=all_instances)
        if action == "install":
            return self.install(
                kwargs.get("apk_path", ""),
                instances=instances,
                all_instances=all_instances,
            )
        if action == "location":
            return self.location(
                str(kwargs.get("country_code", "")),
                instances=instances,
                all_instances=all_instances,
                converge=bool(kwargs.get("converge", True)),
            )
        if action == "run":
            return self.run(
                script=kwargs.get("script"),
                script_path=kwargs.get("script_path"),
                name=kwargs.get("name"),
                instances=instances,
                all_instances=all_instances,
                timeout_seconds=float(kwargs.get("timeout_seconds", 35.0)),
            )
        return self.snapshot(
            str(kwargs.get("operation", "")),
            name=kwargs.get("name"),
            description=str(kwargs.get("description", "")),
            instances=instances,
            all_instances=all_instances,
        )


__all__ = [
    "DEFAULT_CONCURRENCY",
    "FLEET_ACTIONS",
    "FLEET_SCHEMA",
    "MAX_CONCURRENCY",
    "MIN_ENGINE_AVAILABLE_MIB",
    "SNAPSHOT_OPERATIONS",
    "FleetError",
    "FleetOrchestrator",
    "FleetTarget",
]
