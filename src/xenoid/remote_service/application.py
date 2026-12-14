# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import secrets
import stat
import subprocess
import threading
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional

from ..backend import RuntimeManager
from ..cellular import CellularError
from ..config import (
    INSTANCE_NAME_RE,
    InstanceContext,
    InstanceError,
    delete_instance_record,
    initialize_instance,
    list_instances,
    resolve_instance,
)
from ..daemon_client import PROXY_MAX_SOURCE_BYTES, DaemonClient
from ..device_identity import IdentityError, RegenerationJournal
from ..fleet import FLEET_SCHEMA
from ..google_services import PROVIDER_NONE
from ..location import LocationError, LocationStateStore, normalize_country
from ..mcp_server import MCPRuntime, call_fleet_tool, call_tool
from ..proxy_controller import ProxyController
from ..research import ResearchController, ResearchError
from ..snapshots import SnapshotError, SnapshotStore
from ..util import command_timeout
from .auth import AccessGrant, AccessStore, ServiceError
from .constants import (
    MAX_AUTOMATION_SCRIPT_BYTES,
    MAX_CAPTURE_DOWNLOAD_BYTES,
    MAX_REMOTE_LOGCAT_LINES,
    MAX_SCREENSHOT_BYTES,
    PROTOCOL_VERSION,
    SERVER_INFO,
    SUPPORTED_PROTOCOL_VERSIONS,
    _APK_GUEST_STAGE_RE,
    _JOB_ID_RE,
    _LOGCAT_LEVELS,
    _PCAP_MAGICS,
    _REMOTE_INSTANCE_OVERRIDE_FIELDS,
    _SNAPSHOT_NAME_RE,
    _pkg_attr,
)
from .mcp_policy import (
    REMOTE_TOOL_POLICIES,
    OpPolicy,
    _active_remote_tool_policies,
    _complete_result,
    _filtered_schema,
    _format_logcat_lines,
    _infer_proxy_kind,
    _instance_operation_lock,
    _parse_strict_int,
    _remote_tool_catalog,
    _rpc_result,
    _sanitize_image_content_result,
    _sanitize_value,
    _server_meta,
    _tool_result_to_value,
    _unlink_quiet,
    _validate_arguments,
)
from .ws import _coerce_key_code


class ServiceApplication:
    def __init__(
        self,
        project_root: Path,
        *,
        state_home: Optional[Path] = None,
        tool_caller: Callable[[MCPRuntime, str, dict[str, Any]], Any] = call_tool,
        runtime_resolver: Optional[Callable[[str], MCPRuntime]] = None,
        fleet_caller: Callable[..., Any] = call_fleet_tool,
        research_factory: Optional[Callable[[MCPRuntime], Any]] = None,
    ):
        self.project_root = Path(project_root).resolve()
        self.state_home = Path(state_home).resolve() if state_home else None
        self.access = _pkg_attr("AccessStore", AccessStore)(
            self.project_root, state_home=self.state_home
        )
        self._tool_caller = tool_caller
        self._runtime_resolver = runtime_resolver
        self._fleet_caller = fleet_caller
        self._research_factory = research_factory
        self._thread_locks: dict[str, threading.RLock] = {}
        self._thread_locks_guard = threading.Lock()

    def _make_research_controller(self, runtime: MCPRuntime) -> Any:
        if self._research_factory is not None:
            return self._research_factory(runtime)
        return ResearchController(
            runtime.manager,
            daemon_factory=lambda _timeout: runtime.daemon,
        )

    def _private_roots(
        self,
        context: Optional[InstanceContext] = None,
    ) -> tuple[str, ...]:
        roots = [str(self.project_root), str(Path.home())]
        if self.state_home is not None:
            roots.append(str(self.state_home))
        if context is not None:
            roots.append(str(context.project_root))
            roots.append(str(context.state_root))
        return tuple(dict.fromkeys(r for r in roots if r))

    def sanitize(
        self,
        value: Any,
        context: Optional[InstanceContext] = None,
    ) -> Any:
        return _sanitize_value(value, self._private_roots(context))

    def _thread_lock(self, instance_id: str) -> threading.RLock:
        with self._thread_locks_guard:
            return self._thread_locks.setdefault(instance_id, threading.RLock())

    @contextmanager
    def _thread_operation_lock(self, instance_id: str) -> Iterator[None]:
        lock = self._thread_lock(instance_id)
        if not lock.acquire(blocking=False):
            raise ServiceError("instance_busy", http_status=503, rpc_code=-32000)
        try:
            yield
        finally:
            lock.release()

    def _resolve_runtime(self, instance: str) -> MCPRuntime:
        if self._runtime_resolver is not None:
            return self._runtime_resolver(instance)
        context, config, lease = resolve_instance(
            instance,
            project_root=self.project_root,
            state_home=self.state_home,
        )
        manager = RuntimeManager(context, config, lease)
        daemon = DaemonClient(context, lease, manager.docker_base_cmd())
        # Feature tools use MCPRuntime's shared bootstrap prerequisite; explicit
        # observational tools such as health/status remain non-converging.
        return MCPRuntime(
            context,
            config,
            lease,
            manager,
            daemon,
            operation_lock_timeout_seconds=0,
        )

    def resolve_authorized_runtime(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        required_scope: str,
    ) -> MCPRuntime:
        if not grant.permits_scope(required_scope):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        if not isinstance(instance, str) or not INSTANCE_NAME_RE.fullmatch(instance):
            raise ServiceError("instance_invalid", http_status=400)
        if not grant.permits_instance_name(instance):
            raise ServiceError("instance_not_available", http_status=404)
        try:
            runtime = self._resolve_runtime(instance)
        except (InstanceError, OSError) as exc:
            raise ServiceError("instance_not_available", http_status=404) from exc
        if (
            runtime.context.project_root.resolve() != self.project_root
            or not grant.permits_instance(runtime.context)
        ):
            raise ServiceError("instance_not_available", http_status=404)
        return runtime

    @contextmanager
    def locked_authorized_runtime(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        required_scope: str,
        check_regeneration: bool = True,
        migrate_legacy: bool = True,
        check_snapshot: bool = True,
    ) -> Iterator[MCPRuntime]:
        initial = self.resolve_authorized_runtime(
            grant, instance, required_scope=required_scope
        )
        with self._thread_operation_lock(initial.context.instance_id):
            with _instance_operation_lock(initial.context):
                try:
                    current = self._resolve_runtime(instance)
                except (InstanceError, OSError) as exc:
                    raise ServiceError(
                        "instance_not_available", http_status=404
                    ) from exc
                if (
                    current.context.instance_id != initial.context.instance_id
                    or current.context.project_root.resolve() != self.project_root
                    or not grant.permits_instance(current.context)
                ):
                    raise ServiceError("instance_not_available", http_status=404)
                current = replace(current, operation_lock_held=True)
                current.manager.operation_lock_held = True
                if check_snapshot:
                    try:
                        SnapshotStore.assert_runtime_mutation_allowed(current.manager)
                    except SnapshotError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                if check_regeneration:
                    try:
                        regeneration = RegenerationJournal(current.context).load()
                    except IdentityError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                    if regeneration is not None:
                        raise ServiceError(
                            "device_regeneration_pending",
                            http_status=409,
                            data={"phase": regeneration["phase"]},
                        )
                if migrate_legacy:
                    migrate_fn = getattr(
                        current.manager, "migrate_legacy_token_state", None
                    )
                    if callable(migrate_fn):
                        migrate_fn()
                yield current

    def authorized_instances(self, grant: AccessGrant) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for row in list_instances(
            project_root=self.project_root,
            state_home=self.state_home,
        ):
            name = row.get("instanceName")
            if not isinstance(name, str):
                continue
            try:
                context, cfg, lease = resolve_instance(
                    name,
                    project_root=self.project_root,
                    state_home=self.state_home,
                    migrate_legacy=False,
                )
            except InstanceError:
                continue
            if (
                context.project_root.resolve() == self.project_root
                and grant.permits_instance(context)
            ):
                from ..archetypes import ArchetypeError, DEFAULT_ARCHETYPE, load_archetype
                arch_name = getattr(cfg, "device_archetype", DEFAULT_ARCHETYPE)
                row_data: dict[str, Any] = {
                    **context.public_dict(),
                    "slot": lease.slot,
                    "state": lease.state,
                    "archetype": arch_name,
                }
                try:
                    arch = load_archetype(arch_name, self.project_root)
                except ArchetypeError:
                    try:
                        arch = load_archetype(arch_name, Path(__file__).resolve().parents[3])
                    except ArchetypeError:
                        arch = None
                if arch is not None:
                    row_data["archetype"] = arch.archetype_id
                    row_data["display"] = {
                        "width": arch.display_width,
                        "height": arch.display_height,
                    }
                rows.append(row_data)
        return rows

    def _authorized_fleet_targets(
        self,
        grant: AccessGrant,
        instances: Optional[Any],
        all_instances: bool,
        *,
        require_explicit: bool = False,
    ) -> list[str]:
        authorized = {
            row["instanceName"]: row for row in self.authorized_instances(grant)
        }
        has_explicit = instances is not None and not (
            isinstance(instances, str) and not instances.strip()
        )
        if all_instances and has_explicit:
            raise ServiceError("ambiguous_targets", http_status=400)
        if not has_explicit and not all_instances:
            if require_explicit:
                raise ServiceError("no_targets_selected", http_status=400)
            return sorted(authorized)
        if all_instances:
            return sorted(authorized)
        raw_items: list[str]
        if isinstance(instances, str):
            raw_items = [part.strip() for part in instances.split(",")]
        elif isinstance(instances, list):
            raw_items = []
            for item in instances:
                if not isinstance(item, str):
                    raise ServiceError("invalid_instance_name", http_status=400)
                raw_items.append(item.strip())
        else:
            raise ServiceError("invalid_instance_name", http_status=400)
        if not raw_items:
            raise ServiceError("no_targets_selected", http_status=400)
        selected: list[str] = []
        seen: set[str] = set()
        for name in raw_items:
            if not INSTANCE_NAME_RE.fullmatch(name):
                raise ServiceError("invalid_instance_name", http_status=400)
            if name in seen:
                raise ServiceError("duplicate_instance_target", http_status=400)
            if name not in authorized:
                raise ServiceError("instance_not_available", http_status=404)
            seen.add(name)
            selected.append(name)
        return selected

    def _call_fleet(
        self,
        grant: AccessGrant,
        arguments: dict[str, Any],
        *,
        allowed_instances: list[str],
    ) -> dict[str, Any]:
        if self._fleet_caller is call_fleet_tool:
            raw = call_fleet_tool(
                self.project_root,
                arguments,
                state_home=self.state_home,
                allowed_instances=allowed_instances,
            )
            return self.sanitize(raw)
        raw = self._fleet_caller(
            self.project_root,
            arguments,
            state_home=self.state_home,
            allowed_instances=allowed_instances,
        )
        if isinstance(raw, dict) and "content" in raw:
            value, _ = _tool_result_to_value(raw)
            return self.sanitize(value)
        return self.sanitize(raw)

    def fleet_status(
        self,
        grant: AccessGrant,
        *,
        instances: Optional[Any] = None,
        all_instances: bool = False,
        concurrency: int = 4,
    ) -> dict[str, Any]:
        if not grant.permits_scope("read"):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        workers = _parse_strict_int(concurrency, minimum=1, maximum=8, error="invalid_concurrency")
        targets = self._authorized_fleet_targets(grant, instances, all_instances)
        if not targets:
            return {
                "ok": True,
                "schema": FLEET_SCHEMA,
                "action": "status",
                "summary": {"total": 0, "succeeded": 0, "failed": 0},
                "results": [],
            }
        if len(targets) > 32:
            raise ServiceError("fleet_target_limit", http_status=400)
        return self._call_fleet(
            grant,
            {"op": "status", "instances": targets, "allInstances": False, "concurrency": workers},
            allowed_instances=targets,
        )

    def fleet_execute(
        self,
        grant: AccessGrant,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        policy = _pkg_attr("REMOTE_TOOL_POLICIES", REMOTE_TOOL_POLICIES)["xenoid_fleet"]
        op = payload.get("op")
        if not isinstance(op, str) or not policy.op_policies or op not in policy.op_policies:
            raise ServiceError("invalid_tool_arguments", http_status=400)
        op_pol = policy.op_policies[op]
        if not grant.permits_scope(op_pol.scope):
            raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        schema = _filtered_schema(_remote_tool_catalog()["xenoid_fleet"], policy, grant)
        validated = _validate_arguments(schema, payload)
        if op == "snapshot" and validated.get("operation") not in ("create", "list"):
            raise ServiceError(
                "invalid_tool_arguments",
                http_status=400,
                data={"detail": "remote fleet snapshot only permits create or list"},
            )
        targets = self._authorized_fleet_targets(
            grant,
            validated.get("instances"),
            validated.get("allInstances", False),
            require_explicit=(op != "status"),
        )
        if op == "status" and not targets:
            return {
                "ok": True,
                "schema": FLEET_SCHEMA,
                "action": "status",
                "summary": {"total": 0, "succeeded": 0, "failed": 0},
                "results": [],
            }
        if not targets:
            raise ServiceError("no_targets_selected", http_status=400)
        if len(targets) > 32:
            raise ServiceError("fleet_target_limit", http_status=400)
        return self._call_fleet(
            grant,
            {**validated, "instances": targets, "allInstances": False},
            allowed_instances=targets,
        )

    def create_or_clone_instance(
        self,
        grant: AccessGrant,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not grant.permits_scope("admin"):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        allowed = {
            "name",
            "archetype",
            "allowIsaMismatch",
            "fromInstance",
            "cloneData",
            "fromSnapshot",
            "keepDeviceIdentity",
            "country",
            "noGoogleServices",
            "overrides",
        }
        if set(payload) - allowed:
            raise ServiceError("invalid_request", http_status=400)
        requested_archetype: Optional[str] = None
        if payload.get("archetype") is not None:
            raw_arch = payload.get("archetype")
            if not isinstance(raw_arch, str) or not raw_arch.strip():
                raise ServiceError("archetype_invalid", http_status=400)
            from ..archetypes import ArchetypeError, load_archetype

            try:
                arch = load_archetype(raw_arch, self.project_root)
            except ArchetypeError as exc:
                raise ServiceError(exc.code, http_status=400) from exc
            requested_archetype = arch.archetype_id
        staged_country: Optional[str] = None
        if payload.get("country") is not None:
            raw_country = payload.get("country")
            if not isinstance(raw_country, str):
                raise ServiceError("invalid_request", http_status=400)
            try:
                staged_country = normalize_country(raw_country)
            except (CellularError, LocationError) as exc:
                raise ServiceError(exc.code, http_status=400) from exc
        no_google = payload.get("noGoogleServices", False)
        if not isinstance(no_google, bool):
            raise ServiceError("invalid_request", http_status=400)
        name = payload.get("name")
        if not isinstance(name, str) or not INSTANCE_NAME_RE.fullmatch(name):
            raise ServiceError("instance_invalid", http_status=400)
        if not grant.permits_instance_name(name):
            raise ServiceError("instance_not_authorized", http_status=403)
        from_instance = payload.get("fromInstance")
        if from_instance is not None and (
            not isinstance(from_instance, str)
            or not INSTANCE_NAME_RE.fullmatch(from_instance)
        ):
            raise ServiceError("instance_invalid", http_status=400)
        clone_data = payload.get("cloneData", False)
        if not isinstance(clone_data, bool):
            raise ServiceError("invalid_request", http_status=400)
        from_snapshot = payload.get("fromSnapshot")
        if from_snapshot is not None and (
            not isinstance(from_snapshot, str)
            or not _SNAPSHOT_NAME_RE.fullmatch(from_snapshot)
        ):
            raise ServiceError("invalid_snapshot_name", http_status=400)
        keep_identity = payload.get("keepDeviceIdentity", False)
        if not isinstance(keep_identity, bool):
            raise ServiceError("invalid_request", http_status=400)
        raw_overrides = payload.get("overrides")
        overrides: Optional[dict[str, Any]] = None
        if raw_overrides is not None:
            if not isinstance(raw_overrides, Mapping):
                raise ServiceError("invalid_request", http_status=400)
            if set(raw_overrides) - _REMOTE_INSTANCE_OVERRIDE_FIELDS:
                raise ServiceError("invalid_request", http_status=400)
            overrides = dict(raw_overrides)
        if requested_archetype is not None:
            from ..archetypes import host_isa_compatible, load_archetype

            arch = load_archetype(requested_archetype, self.project_root)
            allow_isa = bool(payload.get("allowIsaMismatch", False))
            if not host_isa_compatible(arch) and not allow_isa:
                raise ServiceError("archetype_isa_mismatch", http_status=400)
            overrides = {
                "image": arch.base_image,
                "display_refresh_hz": arch.display_refresh_hz,
                **(overrides or {}),
                "device_archetype": arch.archetype_id,
                **({"allow_isa_mismatch": True} if allow_isa else {}),
            }
        if no_google:
            overrides = {
                **(overrides or {}),
                "google_services_provider": PROVIDER_NONE,
                "google_services_release": PROVIDER_NONE,
            }
        if (clone_data or from_snapshot is not None) and from_instance is None:
            raise ServiceError("invalid_request", http_status=400)
        if from_instance is not None and from_instance == name:
            raise ServiceError("resource_conflict", http_status=409)

        try:
            if from_instance is not None and (clone_data or from_snapshot is not None):
                with self.locked_authorized_runtime(
                    grant,
                    from_instance,
                    required_scope="admin",
                    check_regeneration=True,
                    migrate_legacy=False,
                    check_snapshot=False,
                ) as source_runtime:
                    store = SnapshotStore(
                        source_runtime.manager, state_home=self.state_home
                    )
                    cloned = store.clone(
                        name,
                        source_snapshot=from_snapshot,
                        keep_device_identity=keep_identity,
                        overrides=overrides,
                    )
                new_ctx, new_cfg, new_lease = resolve_instance(
                    name,
                    project_root=self.project_root,
                    state_home=self.state_home,
                    migrate_legacy=False,
                )
                if new_ctx.project_root.resolve() != self.project_root:
                    raise ServiceError("instance_identity_mismatch", http_status=500)
                if staged_country is not None:
                    loc = LocationStateStore(new_ctx.state_root, new_cfg.network_dns_servers)
                    loc.ensure(new_ctx.instance_id, staged_country)
                    loc.set_desired(staged_country)
                return self.sanitize(
                    {
                        "ok": True,
                        "cloned": True,
                        "cloneData": True,
                        "instance": new_ctx.public_dict(),
                        "slot": new_lease.slot,
                        "state": new_lease.state,
                        "sourceInstance": from_instance,
                        "sourceSnapshot": from_snapshot,
                        **({"stagedCountry": staged_country} if staged_country else {}),
                        "regenerateOnFirstUp": bool(
                            cloned.get("regenerateOnFirstUp", not keep_identity)
                        ),
                    },
                    new_ctx,
                )
            if from_instance is not None:
                # Verify source belongs to fixed project and caller grant.
                self.resolve_authorized_runtime(
                    grant, from_instance, required_scope="admin"
                )
            context, cfg, lease = initialize_instance(
                name,
                project_root=self.project_root,
                state_home=self.state_home,
                overrides=overrides,
                from_instance=from_instance,
            )
            if context.project_root.resolve() != self.project_root:
                raise ServiceError("instance_identity_mismatch", http_status=500)
            if staged_country is not None:
                loc = LocationStateStore(context.state_root, cfg.network_dns_servers)
                loc.ensure(context.instance_id, staged_country)
                loc.set_desired(staged_country)
            result: dict[str, Any] = {
                "ok": True,
                "cloned": from_instance is not None,
                "cloneData": False,
                "instance": context.public_dict(),
                "slot": lease.slot,
                "state": lease.state,
                **({"stagedCountry": staged_country} if staged_country else {}),
            }
            if from_instance is not None:
                result["sourceInstance"] = from_instance
            return self.sanitize(result, context)
        except SnapshotError as exc:
            status = (
                404
                if exc.code == "snapshot_not_found"
                else (
                    409
                    if exc.code
                    in {
                        "snapshot_clone_destination_exists",
                        "snapshot_clone_identity_conflict",
                        "snapshot_recovery_required",
                    }
                    else (503 if exc.code == "engine_unavailable" else 400)
                )
            )
            raise ServiceError(exc.code, http_status=status) from exc
        except InstanceError as exc:
            status = (
                409
                if exc.code in {"resource_conflict", "resource_pool_exhausted"}
                else (503 if exc.code in {"instance_busy", "engine_unavailable"} else 400)
            )
            raise ServiceError(exc.code, http_status=status) from exc

    def delete_instance(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant,
            instance,
            required_scope="admin",
            check_regeneration=False,
            migrate_legacy=False,
        ) as current:
            engine = current.manager.delete_owned_runtime(dry_run=dry_run)
            if not isinstance(engine, Mapping) or engine.get("ok") is not True:
                code = (
                    str(engine.get("error") or "resource_conflict")
                    if isinstance(engine, Mapping)
                    else "resource_conflict"
                )
                status = 503 if code == "engine_unavailable" else 409
                raise ServiceError(code, http_status=status)
            if dry_run:
                return self.sanitize(
                    {
                        "schema": "dev.xenoid.instance-delete/v1",
                        "ok": True,
                        "dryRun": True,
                        "instance": current.context.public_dict(),
                        "engine": dict(engine),
                        "record": {
                            "slot": current.lease.slot,
                            "configPresent": current.context.config_path.is_file(),
                            "statePresent": current.context.state_root.is_dir(),
                        },
                    },
                    current.context,
                )
            try:
                record = delete_instance_record(current.context)
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=409) from exc
            return self.sanitize(
                {
                    "schema": "dev.xenoid.instance-delete/v1",
                    "ok": True,
                    "dryRun": False,
                    "instance": current.context.public_dict(),
                    "engine": dict(engine),
                    "record": record,
                },
                current.context,
            )

    def take_screenshot(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        max_size: int = 1080,
        fmt: str = "png",
        quality: int = 85,
    ) -> tuple[bytes, str]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            with command_timeout(30.0):
                raw = runtime.daemon.screenshot(
                    max_size=max_size, fmt=fmt, quality=quality
                )
        except InstanceError as exc:
            status = (
                400
                if exc.code == "invalid_request"
                else (413 if exc.code == "response_too_large" else 503)
            )
            raise ServiceError(exc.code, http_status=status) from exc
        except Exception as exc:
            raise ServiceError("screenshot_failed", http_status=502) from exc
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_SCREENSHOT_BYTES:
            raise ServiceError("daemon_response_invalid", http_status=502)
        valid_magic = (
            raw.startswith(b"\x89PNG\r\n\x1a\n")
            if fmt == "png"
            else raw.startswith(b"\xff\xd8\xff")
        )
        if not valid_magic:
            raise ServiceError("daemon_response_invalid", http_status=502)
        return raw, ("image/png" if fmt == "png" else "image/jpeg")

    def install_uploaded_apk(
        self,
        grant: AccessGrant,
        instance: str,
        host_stage: Path,
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            remote_path = f"/data/local/tmp/.apk-upload-{secrets.token_hex(16)}.apk"
            if not _APK_GUEST_STAGE_RE.fullmatch(remote_path):
                raise ServiceError("apk_staging_invalid", http_status=500)
            try:
                upload = current.manager.adb(["push", str(host_stage), remote_path])
                if not isinstance(upload, Mapping) or upload.get("ok") is not True:
                    raise ServiceError("apk_upload_failed", http_status=502)
                install = current.daemon.app_install(remote_path)
            except ServiceError:
                raise
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("apk_install_failed", http_status=502) from exc
            finally:
                try:
                    current.manager.adb(["shell", "rm", "-f", remote_path])
                except Exception:
                    pass
            if not isinstance(install, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(install), current.context)

    def upload_camera_media(
        self,
        grant: AccessGrant,
        instance: str,
        kind: str,
        host_stage: Path,
    ) -> dict[str, Any]:
        if kind not in {"photo", "video"}:
            raise ServiceError("endpoint_not_found", http_status=404)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            staging_path: Optional[str] = None
            try:
                staged = current.manager.stage_camera_source(str(host_stage))
                if not isinstance(staged, Mapping) or staged.get("ok") is not True:
                    raise ServiceError("camera_upload_failed", http_status=502)
                staging_path = staged.get("stagingPath")
                size = staged.get("size")
                digest = staged.get("sha256")
                if (
                    not isinstance(staging_path, str)
                    or not isinstance(size, int)
                    or isinstance(size, bool)
                    or not isinstance(digest, str)
                ):
                    raise ServiceError("camera_upload_failed", http_status=502)
                result = current.daemon.camera_source(kind, staging_path, size, digest)
            except ServiceError:
                raise
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("camera_source_failed", http_status=502) from exc
            finally:
                if staging_path is not None:
                    try:
                        current.manager.cleanup_camera_staging(staging_path)
                    except Exception:
                        pass
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def import_proxy_source(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        source: str,
        kind: Optional[str] = None,
        enable: bool = True,
        selected_node: str = "",
        udp_allowed: Optional[bool] = None,
        allow_insecure_http: bool = False,
        ipv6_allowed: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(source, str) or not source.strip():
            raise ServiceError("source_invalid", http_status=400)
        try:
            source_bytes = len(source.encode("utf-8"))
        except UnicodeError as exc:
            raise ServiceError("source_invalid", http_status=400) from exc
        if not 0 < source_bytes <= PROXY_MAX_SOURCE_BYTES:
            raise ServiceError(
                "source_too_large"
                if source_bytes > PROXY_MAX_SOURCE_BYTES
                else "source_invalid",
                http_status=413 if source_bytes > PROXY_MAX_SOURCE_BYTES else 400,
            )
        resolved_kind = kind or _infer_proxy_kind(source)
        if resolved_kind not in {"endpoint", "uri_list", "clash", "subscription"}:
            raise ServiceError("source_invalid", http_status=400)
        if (
            not isinstance(enable, bool)
            or not isinstance(selected_node, str)
            or len(selected_node) > 128
            or "\0" in selected_node
            or not isinstance(allow_insecure_http, bool)
            or not isinstance(ipv6_allowed, bool)
        ):
            raise ServiceError("invalid_request", http_status=400)
        if udp_allowed is None:
            stripped = source.strip().lower()
            effective_udp = not (
                resolved_kind == "endpoint"
                and (stripped.startswith("http://") or stripped.startswith("https://"))
            )
        elif isinstance(udp_allowed, bool):
            effective_udp = udp_allowed
        else:
            raise ServiceError("invalid_request", http_status=400)

        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                controller_cls = _pkg_attr("ProxyController", ProxyController)
                controller = controller_cls(
                    current.context,
                    current.config,
                    current.lease,
                    current.manager,
                    current.daemon,
                )
                result = controller.set_source(
                    resolved_kind,
                    source,
                    enable,
                    selected_node=selected_node,
                    udp_allowed=effective_udp,
                    allow_insecure_http=allow_insecure_http,
                    ipv6_allowed=ipv6_allowed,
                )
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=400) from exc
            except Exception as exc:
                raise ServiceError("proxy_import_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def ui_hierarchy(self, grant: AccessGrant, instance: str) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            with command_timeout(30.0):
                result = runtime.daemon.ui_hierarchy()
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("ui_hierarchy_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def ui_action(
        self,
        grant: AccessGrant,
        instance: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        allowed = {"op", "selector", "text", "durationMs", "direction", "timeoutMs"}
        if set(payload) - allowed or not isinstance(payload.get("op"), str):
            raise ServiceError("invalid_request", http_status=400)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                result = current.daemon.ui_action(dict(payload))
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("ui_action_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def automation_jobs_list(
        self, grant: AccessGrant, instance: str
    ) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            result = runtime.daemon.automation_jobs()
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_jobs_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def automation_job_start(
        self,
        grant: AccessGrant,
        instance: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        if set(payload) - {"name", "script", "timeoutMs"}:
            raise ServiceError("invalid_request", http_status=400)
        name = payload.get("name", "console-task.js")
        script = payload.get("script")
        timeout_ms = _parse_strict_int(
            payload.get("timeoutMs", 60000), minimum=1000, maximum=1800000
        )
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > 128
            or not isinstance(script, str)
            or not script.strip()
            or len(script.encode("utf-8")) > MAX_AUTOMATION_SCRIPT_BYTES
        ):
            raise ServiceError("invalid_request", http_status=400)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                result = current.daemon.automation_job_start(
                    name.strip(), script, timeout_ms
                )
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("automation_job_start_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def automation_job_status(
        self, grant: AccessGrant, instance: str, job_id: str
    ) -> dict[str, Any]:
        if not _JOB_ID_RE.fullmatch(job_id or ""):
            raise ServiceError("invalid_request", http_status=400)
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            result = runtime.daemon.automation_job_status(job_id)
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_job_status_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def automation_job_cancel(
        self, grant: AccessGrant, instance: str, job_id: str
    ) -> dict[str, Any]:
        if not _JOB_ID_RE.fullmatch(job_id or ""):
            raise ServiceError("invalid_request", http_status=400)
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="control"
        )
        try:
            result = runtime.daemon.automation_job_cancel(job_id)
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_job_cancel_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def remote_input(
        self, grant: AccessGrant, instance: str, kind: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as runtime:
            return self._remote_input_unlocked(runtime, kind, payload)

    def _remote_input_unlocked(
        self, runtime: MCPRuntime, kind: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        try:
            if kind == "tap":
                if set(payload) != {"x", "y"}:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.tap(
                    _parse_strict_int(payload["x"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y"], minimum=0, maximum=4096),
                )
            elif kind == "swipe":
                if set(payload) - {"x1", "y1", "x2", "y2", "durationMs"} or not {
                    "x1",
                    "y1",
                    "x2",
                    "y2",
                }.issubset(payload):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.swipe(
                    _parse_strict_int(payload["x1"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y1"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["x2"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y2"], minimum=0, maximum=4096),
                    _parse_strict_int(
                        payload.get("durationMs", 300), minimum=16, maximum=15000
                    ),
                )
            elif kind == "longpress":
                if set(payload) - {"x", "y", "durationMs"} or not {"x", "y"}.issubset(
                    payload
                ):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.longpress(
                    _parse_strict_int(payload["x"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y"], minimum=0, maximum=4096),
                    _parse_strict_int(
                        payload.get("durationMs", 800), minimum=200, maximum=15000
                    ),
                )
            elif kind == "pinch":
                required = {"cx", "cy", "startRadius", "endRadius"}
                if set(payload) - (required | {"durationMs"}) or not required.issubset(
                    payload
                ):
                    raise ServiceError("invalid_request", http_status=400)
                start_r = _parse_strict_int(
                    payload["startRadius"], minimum=10, maximum=2000
                )
                end_r = _parse_strict_int(
                    payload["endRadius"], minimum=10, maximum=2000
                )
                if start_r == end_r:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.pinch(
                    _parse_strict_int(payload["cx"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["cy"], minimum=0, maximum=4096),
                    start_r,
                    end_r,
                    _parse_strict_int(
                        payload.get("durationMs", 400), minimum=50, maximum=15000
                    ),
                )
            elif kind == "key":
                if set(payload) - {"keyCode", "keycode", "name"}:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.input_key(_coerce_key_code(payload))
            elif kind == "text":
                if set(payload) != {"text"}:
                    raise ServiceError("invalid_request", http_status=400)
                text = payload["text"]
                if (
                    not isinstance(text, str)
                    or not 1 <= len(text) <= 4096
                    or "\0" in text
                ):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.input_text(text)
            else:
                raise ServiceError("endpoint_not_found", http_status=404)
        except ServiceError:
            raise
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("input_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def read_logcat(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        package: Optional[str] = None,
        tag: Optional[str] = None,
        level: str = "V",
        lines: int = 200,
    ) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        line_count = _parse_strict_int(
            lines, minimum=1, maximum=MAX_REMOTE_LOGCAT_LINES
        )
        if not isinstance(level, str) or level not in _LOGCAT_LEVELS:
            raise ServiceError("invalid_request", http_status=400)
        clean_pkg = package.strip() if isinstance(package, str) and package.strip() else None
        clean_tag = tag.strip() if isinstance(tag, str) and tag.strip() else None
        try:
            with command_timeout(30.0):
                raw = self._make_research_controller(runtime).logcat_read(
                    package=clean_pkg,
                    tag=clean_tag,
                    min_level=level,
                    lines=line_count,
                )
        except (InstanceError, ResearchError) as exc:
            raise ServiceError(exc.code, http_status=400) from exc
        except Exception as exc:
            raise ServiceError("logcat_read_failed", http_status=502) from exc
        if not isinstance(raw, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        payload = dict(raw)
        if "lines" not in payload:
            payload["lines"] = _format_logcat_lines(payload.get("entries"))
        return self.sanitize(payload, runtime.context)

    def prepare_capture_download(
        self,
        grant: AccessGrant,
        instance: str,
    ) -> tuple[Optional[Path], Optional[bytes]]:
        with self.locked_authorized_runtime(
            grant,
            instance,
            required_scope="inspect",
            check_regeneration=False,
            migrate_legacy=False,
        ) as current:
            reader = getattr(current.manager, "capture_read_bytes", None)
            if callable(reader):
                try:
                    raw = reader()
                except InstanceError as exc:
                    raise ServiceError(exc.code, http_status=404) from exc
                except Exception as exc:
                    raise ServiceError("capture_download_failed", http_status=502) from exc
                if (
                    not isinstance(raw, bytes)
                    or not 24 <= len(raw) <= MAX_CAPTURE_DOWNLOAD_BYTES
                    or raw[:4] not in _PCAP_MAGICS
                ):
                    raise ServiceError("capture_not_available", http_status=404)
                return None, raw

            uploads_dir = current.context.state_root / "uploads"
            uploads_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                dir_info = uploads_dir.lstat()
            except OSError as exc:
                raise ServiceError("capture_download_failed", http_status=500) from exc
            if (
                not stat.S_ISDIR(dir_info.st_mode)
                or stat.S_ISLNK(dir_info.st_mode)
                or dir_info.st_uid != os.getuid()
            ):
                raise ServiceError("capture_download_failed", http_status=500)
            os.chmod(uploads_dir, 0o700)

            stage_path = uploads_dir / f".pcap-download-{secrets.token_hex(16)}.pcap"
            try:
                controller = self._make_research_controller(current)
                # Strictly read-only export: never stop or purge a capture on HTTP GET.
                res = controller.capture_export(stage_path)
                if not isinstance(res, Mapping) or res.get("ok") is not True:
                    code = (
                        str(res.get("errorCode") or res.get("error") or "capture_not_available")
                        if isinstance(res, Mapping)
                        else "capture_not_available"
                    )
                    status = (
                        409
                        if code == "capture_still_running"
                        else (
                            404
                            if code in {"capture_not_found", "capture_file_missing", "capture_not_available"}
                            else (
                                413
                                if code == "capture_too_large"
                                else (503 if code == "host_privilege_required" else 502)
                            )
                        )
                    )
                    raise ServiceError(code, http_status=status)
                info = stage_path.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or not stat.S_ISREG(info.st_mode)
                    or not 24 <= info.st_size <= MAX_CAPTURE_DOWNLOAD_BYTES
                ):
                    raise ServiceError("capture_download_failed", http_status=502)
                with stage_path.open("rb") as fh:
                    magic = fh.read(4)
                if magic not in _PCAP_MAGICS:
                    raise ServiceError("capture_download_failed", http_status=502)
                return stage_path, None
            except ServiceError:
                _unlink_quiet(stage_path)
                raise
            except (InstanceError, ResearchError) as exc:
                _unlink_quiet(stage_path)
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                _unlink_quiet(stage_path)
                raise ServiceError("capture_download_failed", http_status=502) from exc

    def download_capture(
        self,
        grant: AccessGrant,
        instance: str,
    ) -> bytes:
        stage_path, raw = self.prepare_capture_download(grant, instance)
        if raw is not None:
            return raw
        assert stage_path is not None
        try:
            return stage_path.read_bytes()
        finally:
            _unlink_quiet(stage_path)

    def remote_tools(self, grant: AccessGrant) -> list[dict[str, Any]]:
        catalog = _remote_tool_catalog()
        active_policies = _active_remote_tool_policies(catalog)
        result: list[dict[str, Any]] = []
        for name in sorted(active_policies):
            policy = active_policies[name]
            if policy.op_policies:
                allowed_ops = policy.allowed_ops(grant) or []
                if not allowed_ops:
                    continue
                any_mutating = any(policy.op_policies[o].mutating for o in allowed_ops)
                any_destructive = any(policy.op_policies[o].destructive for o in allowed_ops)
            else:
                if not grant.permits_scope(policy.scope):
                    continue
                any_mutating = policy.mutating
                any_destructive = policy.destructive or policy.mutating
            base = catalog[name]
            suffix = "" if policy.project_scoped else "; requires an explicit authorized instance"
            result.append(
                {
                    "name": name,
                    "description": base.get("description", name) + suffix,
                    "inputSchema": _filtered_schema(base, policy, grant),
                    "annotations": {
                        "readOnlyHint": not any_mutating,
                        "destructiveHint": any_destructive,
                        "idempotentHint": not any_mutating,
                    },
                }
            )
        return result

    def initialize_result(self, params: Mapping[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {}},
            "serverInfo": dict(_pkg_attr("SERVER_INFO", SERVER_INFO)),
            "instructions": (
                "Call xenoid_instances(op='list') first. Every instance-scoped tool "
                "requires an explicit authorized instance. xenoid_up is the production "
                "convergence operation."
            ),
        }

    def _execute_instances_tool(
        self,
        grant: AccessGrant,
        arguments: Any,
    ) -> dict[str, Any]:
        policy = _pkg_attr("REMOTE_TOOL_POLICIES", REMOTE_TOOL_POLICIES)["xenoid_instances"]
        if not isinstance(arguments, dict) or not isinstance(arguments.get("op"), str):
            raise ServiceError("invalid_tool_arguments")
        op = arguments["op"]
        if not policy.op_policies or op not in policy.op_policies:
            raise ServiceError("invalid_tool_arguments")
        op_pol = policy.op_policies[op]
        if not grant.permits_scope(op_pol.scope):
            raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        schema = _filtered_schema(_remote_tool_catalog()["xenoid_instances"], policy, grant)
        validated = _validate_arguments(schema, arguments)
        if op == "list":
            return _complete_result({"ok": True, "instances": self.authorized_instances(grant)})
        if op in {"create", "clone"}:
            payload: dict[str, Any] = {"name": validated.get("name")}
            if op == "clone":
                payload["fromInstance"] = validated.get("source")
                payload["cloneData"] = True
                if validated.get("snapshot") is not None:
                    payload["fromSnapshot"] = validated["snapshot"]
                if validated.get("keepDeviceIdentity") is not None:
                    payload["keepDeviceIdentity"] = validated["keepDeviceIdentity"]
            if validated.get("country") is not None:
                payload["country"] = validated["country"]
            if validated.get("noGoogleServices") is not None:
                payload["noGoogleServices"] = validated["noGoogleServices"]
            overrides: dict[str, Any] = {}
            if validated.get("cpus") is not None:
                overrides["cpus"] = validated["cpus"]
            if validated.get("memoryMb") is not None:
                overrides["memory_mb"] = validated["memoryMb"]
            if validated.get("gpuMode") is not None:
                overrides["gpu_mode"] = validated["gpuMode"]
            if overrides:
                payload["overrides"] = overrides
            try:
                value = self.create_or_clone_instance(grant, payload)
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code == "insufficient_scope":
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)
        if op == "delete":
            target = validated.get("name")
            if not isinstance(target, str):
                raise ServiceError("invalid_tool_arguments")
            try:
                value = self.delete_instance(grant, target, dry_run=bool(validated.get("dryRun", False)))
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code == "insufficient_scope":
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)
        raise ServiceError("invalid_tool_arguments")

    def _execute_tool(
        self,
        grant: AccessGrant,
        name: str,
        arguments: Any,
    ) -> dict[str, Any]:
        if name == "xenoid_instances":
            return self._execute_instances_tool(grant, arguments)
        if name == "xenoid_fleet":
            try:
                value = self.fleet_execute(grant, arguments if isinstance(arguments, Mapping) else {})
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code in {"insufficient_scope", "invalid_tool_arguments"}:
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)

        catalog = _remote_tool_catalog()
        active_policies = _active_remote_tool_policies(catalog)
        policy = active_policies.get(name)
        if policy is None:
            raise ServiceError("unknown_tool", f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            raise ServiceError("invalid_tool_arguments")
        if policy.op_policies:
            raw_op = arguments.get("op")
            if not isinstance(raw_op, str) or raw_op not in policy.op_policies:
                raise ServiceError("invalid_tool_arguments")
            op_pol = policy.op_policies[raw_op]
            if not grant.permits_scope(op_pol.scope):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        else:
            op_pol = OpPolicy(policy.scope, policy.mutating, policy.destructive)
            if not grant.permits_scope(op_pol.scope):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)

        base = catalog[name]
        schema = _filtered_schema(base, policy, grant)
        validated = _validate_arguments(schema, arguments)
        instance = validated.pop("instance")

        # Proxy check records a fresh proof and may quarantine; enforce control scope + lock.
        if name == "xenoid_proxy" and validated.get("op") == "status" and bool(validated.get("check", False)):
            if not grant.permits_scope("control"):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
            op_pol = OpPolicy("control", True, False)
        if name == "xenoid_up" and bool(validated.get("dryRun", False)):
            op_pol = OpPolicy("read", False, False)
        if name == "xenoid_device" and validated.get("op") == "regenerate" and bool(validated.get("dryRun", False)):
            op_pol = OpPolicy("read", False, False)

        if not grant.permits_instance_name(instance):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
        try:
            initial = self._resolve_runtime(instance)
        except (InstanceError, OSError):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
        if (
            initial.context.project_root.resolve() != self.project_root
            or not grant.permits_instance(initial.context)
        ):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)

        def invoke(runtime: MCPRuntime) -> dict[str, Any]:
            private_roots = self._private_roots(runtime.context)
            try:
                execution_timeout = (
                    7200.0
                    if name == "xenoid_up"
                    else (900.0 if op_pol.mutating else 60.0)
                )
                with command_timeout(execution_timeout):
                    raw = self._tool_caller(runtime, name, validated)
                sanitize_image_fn = _pkg_attr(
                    "_sanitize_image_content_result", _sanitize_image_content_result
                )
                image_result = sanitize_image_fn(raw, private_roots)
                if image_result is not None:
                    return image_result
                value, is_error = _tool_result_to_value(raw)
                if (
                    name == "xenoid_logcat"
                    and isinstance(value, dict)
                    and "lines" not in value
                    and isinstance(value.get("entries"), list)
                ):
                    value = {**value, "lines": _format_logcat_lines(value["entries"])}
                elif (
                    name == "xenoid_capture"
                    and validated.get("op") == "status"
                    and isinstance(value, dict)
                    and "active" not in value
                ):
                    value = {
                        **value,
                        "active": bool(value.get("running") or value.get("state") == "running"),
                    }
            except ServiceError:
                raise
            except subprocess.TimeoutExpired:
                value, is_error = {"ok": False, "error": "remote_operation_timeout"}, True
            except (InstanceError, ResearchError) as exc:
                value, is_error = {"ok": False, "error": exc.code}, True
            except Exception:
                value, is_error = {"ok": False, "error": "remote_operation_failed"}, True
            sanitized = _sanitize_value(value, private_roots)
            return _complete_result(sanitized, is_error=is_error)

        if not op_pol.mutating:
            return invoke(initial)

        with self._thread_operation_lock(initial.context.instance_id):
            with _instance_operation_lock(initial.context):
                try:
                    current = self._resolve_runtime(instance)
                except (InstanceError, OSError):
                    return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
                if (
                    current.context.instance_id != initial.context.instance_id
                    or current.context.project_root.resolve() != self.project_root
                    or not grant.permits_instance(current.context)
                ):
                    return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
                current = replace(current, operation_lock_held=True)
                current.manager.operation_lock_held = True
                is_regeneration = name == "xenoid_device" and validated.get("op") == "regenerate"
                is_snapshot_mut = name == "xenoid_snapshot" and validated.get("op") in {"create", "restore", "delete"}
                if name != "xenoid_up" and not is_snapshot_mut and not is_regeneration:
                    try:
                        SnapshotStore.assert_runtime_mutation_allowed(current.manager)
                    except SnapshotError as exc:
                        return _complete_result({"ok": False, "error": exc.code}, is_error=True)
                if name != "xenoid_up" and not is_regeneration:
                    try:
                        regeneration = RegenerationJournal(current.context).load()
                    except IdentityError as exc:
                        return _complete_result({"ok": False, "error": exc.code}, is_error=True)
                    if regeneration is not None:
                        return _complete_result(
                            {
                                "ok": False,
                                "error": "device_regeneration_pending",
                                "phase": regeneration["phase"],
                            },
                            is_error=True,
                        )
                if not bool(validated.get("dryRun", False)):
                    current.manager.migrate_legacy_token_state()
                return invoke(current)

    def dispatch(
        self,
        grant: AccessGrant,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        if request.get("jsonrpc") != "2.0" or "id" not in request:
            raise ServiceError("invalid_request", rpc_code=-32600)
        id_ = request.get("id")
        if (
            isinstance(id_, bool)
            or id_ is None
            or not isinstance(id_, (str, int, float))
        ):
            raise ServiceError("invalid_request", rpc_code=-32600)
        method = request.get("method")
        params = request.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            raise ServiceError("invalid_request", rpc_code=-32600)
        if method == "initialize":
            return _rpc_result(id_, self.initialize_result(params))
        if method == "ping":
            return _rpc_result(id_, {})
        if method == "tools/list":
            meta = {**_server_meta(), "scopes": sorted(grant.scopes)}
            return _rpc_result(
                id_,
                {
                    "tools": self.remote_tools(grant),
                    "_meta": meta,
                },
            )
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise ServiceError("invalid_tool_name")
            return _rpc_result(
                id_,
                self._execute_tool(grant, name, params.get("arguments", {})),
            )
        raise ServiceError(
            "method_not_found",
            f"Method not found: {method}",
            http_status=404,
            rpc_code=-32601,
        )
