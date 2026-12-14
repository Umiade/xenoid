# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any, Optional

from ..archetypes import (
    ArchetypeError,
    DEFAULT_ARCHETYPE,
    load_archetype,
)
from ..backend import RuntimeManager
from ..cellular import CellularError
from ..config import (
    InstanceError,
    RUNTIME_RESOURCE_FIELDS,
    delete_instance_record,
    initialize_instance,
    list_instances,
    merge_config,
    resolve_instance,
    save_config,
    select_instance_name,
)
from ..daemon_client import DaemonClient
from ..device_identity import IdentityError
from ..fleet import FleetError
from ..google_services import PROVIDER_NONE
from ..location import LocationError, normalize_country
from ._common import _pkg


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
    requested_archetype = getattr(args, "archetype", None)
    allow_isa_mismatch = bool(getattr(args, "allow_isa_mismatch", False))
    if requested_archetype is not None:
        try:
            arch = load_archetype(requested_archetype, args.project_root)
        except ArchetypeError as exc:
            raise InstanceError(exc.code, str(exc)) from exc
        if not _pkg().host_isa_compatible(arch) and not allow_isa_mismatch:
            raise InstanceError(
                "archetype_isa_mismatch",
                f"archetype '{arch.archetype_id}' requires ARMv9 SVE2 (not supported by Apple Silicon guests); "
                "use an ARMv8.2 archetype or pass --allow-isa-mismatch for non-stealth compatibility mode",
            )
        overrides["device_archetype"] = arch.archetype_id
        if allow_isa_mismatch:
            overrides["allow_isa_mismatch"] = True
        if "image" not in overrides and arch.base_image:
            overrides["image"] = arch.base_image
        if "display_refresh_hz" not in overrides:
            overrides["display_refresh_hz"] = arch.display_refresh_hz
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
    staged_country: Optional[str] = None
    requested_country = getattr(args, "country", None)
    if requested_country is not None:
        try:
            staged_country = normalize_country(requested_country)
        except (CellularError, LocationError) as exc:
            raise InstanceError(exc.code, exc.code) from exc
    if clone_data:
        source = _pkg().RuntimeManager(*resolve_instance(
            args.from_instance, project_root=args.project_root, migrate_legacy=False,
        ))
        src_arch = getattr(source.cfg, "device_archetype", DEFAULT_ARCHETYPE)
        if "device_archetype" in overrides and overrides["device_archetype"] != src_arch:
            raise InstanceError(
                "archetype_clone_mismatch",
                f"cannot clone /data from archetype {src_arch} into {overrides['device_archetype']}",
            )
        result = _pkg().SnapshotStore(source).clone(
            args.instance_name,
            source_snapshot=args.from_snapshot,
            keep_device_identity=args.keep_device_identity,
            overrides=overrides,
        )
        if result.get("ok") is True and staged_country is not None:
            dst_ctx, dst_cfg, _ = resolve_instance(
                args.instance_name, project_root=args.project_root, migrate_legacy=False,
            )
            loc_store = _pkg().LocationStateStore(dst_ctx.state_root, dst_cfg.network_dns_servers)
            loc_store.ensure(dst_ctx.instance_id, staged_country)
            loc_store.set_desired(staged_country)
            result["stagedCountry"] = staged_country
        _pkg().emit_result(result, args, view="init")
        return 0 if result.get("ok") is True else 1
    context, cfg, lease = initialize_instance(
        args.instance_name,
        project_root=args.project_root,
        overrides=overrides,
        template_path=getattr(args, "config", None),
        from_instance=getattr(args, "from_instance", None),
    )
    if staged_country is not None:
        loc_store = _pkg().LocationStateStore(context.state_root, cfg.network_dns_servers)
        loc_store.ensure(context.instance_id, staged_country)
        loc_store.set_desired(staged_country)
    payload: dict[str, Any] = {
        "ok": True,
        "instance": context.public_dict(),
        "slot": lease.slot,
        "config": cfg,
    }
    if staged_country is not None:
        payload["stagedCountry"] = staged_country
    _pkg().emit_result(payload, args, view="init")
    return 0


def cmd_instance_list(args: argparse.Namespace) -> int:
    _pkg().emit_result(
        {
            "ok": True,
            "instances": list_instances(project_root=args.project_root),
        },
        args,
        view="instance_list",
    )
    return 0


def cmd_instance_create(args: argparse.Namespace) -> int:
    args.instance_name = select_instance_name(args.name)
    args.from_instance = None
    args.clone_data = False
    args.from_snapshot = None
    args.keep_device_identity = False
    return _pkg().cmd_init(args)


def cmd_instance_clone(args: argparse.Namespace) -> int:
    args.instance_name = select_instance_name(args.name)
    args.from_instance = select_instance_name(args.source)
    args.clone_data = True
    args.config = None
    args.no_google_services = False
    args.backend = None
    args.image = None
    return _pkg().cmd_init(args)


def cmd_delete(args: argparse.Namespace) -> int:
    dry_run = bool(getattr(args, "dry_run", False))
    engine = _pkg().runtime(args).delete_owned_runtime(dry_run=dry_run)
    if engine.get("ok") is not True:
        _pkg().emit_result(
            {
                "schema": "dev.xenoid.instance-delete/v1",
                "ok": False,
                "dryRun": dry_run,
                "instance": args.context.public_dict(),
                "engine": engine,
                "error": engine.get("error", "resource_conflict"),
            },
            args,
            view="delete",
        )
        return 1
    if dry_run:
        _pkg().emit_result(
            {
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
            },
            args,
            view="delete",
        )
        return 0
    record = delete_instance_record(args.context)
    _pkg().emit_result(
        {
            "schema": "dev.xenoid.instance-delete/v1",
            "ok": True,
            "dryRun": False,
            "instance": args.context.public_dict(),
            "engine": engine,
            "record": record,
        },
        args,
        view="delete",
    )
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    _pkg().print_json({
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
    _pkg().print_json({
        "ok": True,
        "instance": args.context.public_dict(),
        "config": cfg,
    })
    return 0


def cmd_prune_backups(args: argparse.Namespace) -> int:
    result = _pkg().SnapshotStore(_pkg().runtime(args)).prune_backups()
    _pkg().print_json(result)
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
        return _pkg()._up_result(args, manager)


def _guard_fleet_mutation(target: Any, manager: RuntimeManager, action: str) -> None:
    # Each worker owns its instance lock. Up and snapshot actions own their
    # recovery protocols and cannot be blocked by their own pending receipts.
    if action not in {"up", "snapshot"}:
        _pkg().SnapshotStore.assert_runtime_mutation_allowed(manager)
    if action != "up":
        try:
            state = _pkg().RegenerationJournal(target.context).load()
        except IdentityError as exc:
            raise FleetError(exc.code) from exc
        if state is not None:
            raise FleetError("device_regeneration_pending")
    manager.migrate_legacy_token_state()


def _fleet_daemon_client(context: Any, lease: Any, manager: RuntimeManager) -> DaemonClient:
    _pkg()._require_daemon_bootstrap(manager)
    return _pkg().daemon(argparse.Namespace(context=context, lease=lease), manager)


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
        fleet = _pkg().FleetOrchestrator(
            args.project_root, concurrency=args.concurrency, executor_factory=_pkg()._FleetUpExecutor,
            daemon_factory=_pkg()._fleet_daemon_client,
            mutation_guard=None if getattr(args, "dry_run", False) else _pkg()._guard_fleet_mutation,
        )
        if action == "run":
            script_path = Path(args.script).expanduser()
            result = fleet.run(
                script=_pkg()._read_automation_source(script_path), name=script_path.name, **targets,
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
    _pkg().emit_result(
        _pkg()._public_fleet_result(result),
        args,
        view="fleet_status" if action == "status" else None,
    )
    return 0 if result.get("ok") is True else 1
