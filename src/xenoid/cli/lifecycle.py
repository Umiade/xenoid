# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import hashlib
import sys
import time
from pathlib import Path
from typing import (
    Any,
    Callable,
    Mapping,
    Optional,
)

from ..backend import RuntimeManager
from ..config import InstanceError
from ..device_identity import IdentityError
from ..google_services import (
    AVAILABILITY_PRODUCTION,
    GoogleServicesError,
    PROVIDER_MICROG,
    PROVIDER_NONE,
    ensure_google_services_assets,
    load_release_spec,
    quick_validate_assets,
)
from ..human_output import (
    emit_progress_event,
    resolve_output_mode,
    stderr_is_human,
)
from ..location import LocationError
from ..storage import StorageError
from ..util import command_timeout, write_json_file
from ._common import _pkg


def cmd_setup(args: argparse.Namespace) -> int:
    is_linux = sys.platform.startswith("linux")
    with_build_tools = bool(getattr(args, "with_build_tools", False))
    dry_run = bool(getattr(args, "dry_run", False))
    if is_linux:
        script = args.project_root / "scripts" / "setup-linux-binderfs.sh"
        cmd = [str(script)] + (["--dry-run"] if dry_run else [])
        mode = "linux-binderfs"
    else:
        script = args.project_root / "scripts" / "install-macos-runtime.sh"
        cmd = [str(script)]
        if dry_run:
            cmd.append("--dry-run")
        if with_build_tools:
            cmd.append("--with-build-tools")
        else:
            cmd.append("--runtime-only")
        mode = "full" if with_build_tools else "runtime-only"

    if stderr_is_human(args) and not dry_run:
        sys.stderr.write(f"[xenoid] Running {script.name} ({mode})...\n")
        sys.stderr.flush()
        completed = _pkg().subprocess.run(
            cmd,
            cwd=args.project_root,
            env=_pkg().command_env(args),
            check=False,
        )
        result: dict[str, Any] = {
            "ok": completed.returncode == 0,
            "returncode": completed.returncode,
            "script": script.name,
            "mode": mode,
        }
        _pkg().emit_result(result, args, view="setup")
        return 0 if result["ok"] else (completed.returncode or 1)

    proc = _pkg().run_bounded(
        cmd,
        cwd=args.project_root,
        env=_pkg().command_env(args),
        deadline=time.monotonic() + 3600.0,
        project_root=args.project_root,
    )
    result = {
        "ok": proc.ok,
        "state": proc.state,
        "errorCode": proc.error_code,
        "returncode": proc.returncode,
        "stdout": proc.stdout_tail,
        "stderr": proc.stderr_tail,
        "script": script.name,
        "mode": mode,
    }
    _pkg().emit_result(result, args, view="setup")
    return 0 if result.get("ok") else 1


def cmd_install_runtime(args: argparse.Namespace) -> int:
    # Preserve full toolchain default when invoked via legacy `install-runtime` alias.
    if getattr(args, "with_build_tools", None) is None:
        args.with_build_tools = not bool(getattr(args, "runtime_only", False))
    return _pkg().cmd_setup(args)


def cmd_doctor(args: argparse.Namespace) -> int:
    report = _pkg().build_doctor_report(
        args.context,
        args.config,
        args.lease,
        full=args.full,
        require_runtime=args.require_runtime,
    )
    if args.out:
        write_json_file(Path(args.out), report)
    _pkg().emit_result(report, args, view="doctor")
    return 0 if report["ok"] else 1


def cmd_bugreport(args: argparse.Namespace) -> int:
    from ..bugreport import BugreportError, create_bugreport

    if getattr(args, "out", None):
        out_path = Path(args.out).expanduser()
    else:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        instance = (
            getattr(args, "instance_name", None)
            or getattr(args, "instance", None)
            or "default"
        )
        project_root = getattr(args, "project_root", None)
        if project_root is None:
            context = getattr(args, "context", None)
            project_root = getattr(context, "project_root", Path.cwd())
        out_path = (
            Path(project_root)
            / ".xenoid"
            / "logs"
            / f"xenoid-bugreport-{instance}-{stamp}.zip"
        )
    manager = _pkg().runtime(args)
    try:
        result = create_bugreport(
            manager,
            out_path=out_path,
            include_doctor=not bool(getattr(args, "no_doctor", False)),
            logcat_lines=int(getattr(args, "logcat_lines", 400)),
            docker_log_lines=int(getattr(args, "docker_log_lines", 400)),
        )
    except BugreportError as exc:
        result = exc.as_dict()
    except ValueError as exc:
        result = {
            "ok": False,
            "error": "bugreport_invalid_argument",
            "message": str(exc),
        }
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


_CONSOLE_BIND = "127.0.0.1"


_CONSOLE_PORT = 8765


_UP_TIMEOUT_SECONDS = 7200.0


def _write_up_progress(event: Mapping[str, Any], *, human: bool = False) -> None:
    emit_progress_event(event, human=human)


def _execute_convergence(
    args: argparse.Namespace,
    *,
    manager: Optional[RuntimeManager] = None,
    regeneration_capability: Any = None,
    skip_build: Optional[bool] = None,
) -> dict[str, Any]:
    executor = _pkg().ConvergenceExecutor(manager or _pkg().runtime(args))
    human = stderr_is_human(args)
    effective_skip_build = (
        bool(getattr(args, "skip_build", False))
        if skip_build is None
        else bool(skip_build)
    )
    with command_timeout(_pkg()._UP_TIMEOUT_SECONDS):
        return executor.run(
            progress=lambda event: _pkg()._write_up_progress(event, human=human),
            skip_build=effective_skip_build,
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
    _pkg()._write_up_progress(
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
    _pkg()._write_up_progress(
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
    _pkg().SnapshotStore.assert_runtime_mutation_allowed(manager, allow_clone_identity=True)
    if not _pkg().SnapshotStore.has_clone_identity_intent(manager):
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

    return _pkg().SnapshotStore(manager).complete_clone_identity(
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
            return _pkg()._execute_device_regeneration(namespace)
        except (IdentityError, InstanceError, LocationError, StorageError) as exc:
            return _pkg()._regeneration_exception_result(args.context, exc)

    if not args.dry_run and not completing_clone:
        clone = _pkg()._complete_clone_identity_for_up(
            args, manager,
            lambda: _pkg()._up_locked_result(args, manager, completing_clone=True),
            regenerate,
        )
        if clone is not None:
            return clone

    # Resume a pending v3 transaction before acquisition of any Google assets.
    try:
        regeneration = _pkg().RegenerationJournal(args.context).load()
    except IdentityError as exc:
        return _pkg()._regeneration_exception_result(args.context, exc)
    if regeneration is not None:
        return _pkg()._regeneration_dry_run_result(regeneration) if args.dry_run else regenerate(args)
    try:
        _pkg()._prepare_google_assets_for_up(args)
    except GoogleServicesError as exc:
        return exc.as_dict()
    return _pkg()._execute_convergence(args, manager=manager)


def _up_result(args: argparse.Namespace, manager: RuntimeManager) -> dict[str, Any]:
    engine = (
        {"ok": manager.engine_reachable(), "started": False, "error": "engine_unavailable"}
        if args.dry_run
        else manager.ensure_engine_started()
    )
    if engine.get("ok") is not True:
        return {"command": "up", "ok": False, "dryRun": args.dry_run, **engine}
    if engine.get("started") is True:
        _pkg()._write_up_progress({
            "schema": "dev.xenoid.progress/v1", "command": "up", "phase": "engine",
            "state": "passed", "durationMs": 0, "detail": "started",
        })
    with _pkg().cli_operation_lock(args):
        return _pkg()._up_locked_result(args, manager)


def cmd_up(args: argparse.Namespace) -> int:
    result = _pkg()._up_result(args, _pkg().runtime(args))
    _pkg().emit_result(result, args, view="up")
    return 0 if result.get("ok") else 1


def cmd_start(args: argparse.Namespace) -> int:
    mgr = _pkg().runtime(args)
    with _pkg().cli_operation_lock(args):
        result = mgr.start(dry_run=args.dry_run, wait=not args.no_wait, install_daemon_apk=args.install_daemon, start_colima=args.start_colima, adb_root=not args.no_adb_root, skip_preflight=args.skip_preflight, recreate=args.recreate, defer_proxy=False)
    _pkg().print_json(result)
    return 0 if result.get("ok") or args.dry_run else 1


def cmd_stop(args: argparse.Namespace) -> int:
    with _pkg().cli_operation_lock(args):
        result = _pkg().runtime(args).stop()
    _pkg().emit_result(result, args, view="stop")
    return 0 if result.get("ok") else 1


def cmd_logs(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).runtime_logs(args.out_dir)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_view(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).view()
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


def cmd_console(args: argparse.Namespace) -> int:
    from ..remote_service import ServiceError, serve_console

    raw_scopes = getattr(args, "scopes", None)
    if raw_scopes:
        scopes: tuple[str, ...] = tuple(
            s.strip() for s in str(raw_scopes).split(",") if s.strip()
        )
    else:
        base = ["read", "control", "inspect", "admin"]
        if bool(getattr(args, "allow_root", False)):
            base.append("root")
        scopes = tuple(base)
    try:
        return serve_console(
            args.project_root,
            bind=args.bind,
            port=args.port,
            open_browser=bool(getattr(args, "open_browser", True)),
            scopes=scopes,
            instance=getattr(args, "console_instance", None) or getattr(args, "instance", None),
            copy_token=bool(getattr(args, "copy_token", True)),
            human=resolve_output_mode(args) == "human",
        )
    except ServiceError as exc:
        raise InstanceError(exc.code) from exc


def cmd_screenshot(args: argparse.Namespace) -> int:
    image = _pkg().transport_client(args).screenshot(args.max_size, args.format, args.quality)
    error = _pkg()._atomic_write_private_output(args.out, image, operation="screenshot")
    if error is not None:
        _pkg().print_json({"ok": False, "error": error})
        return 1
    _pkg().print_json({
        "ok": True, "bytes": len(image), "format": args.format,
        "sha256": hashlib.sha256(image).hexdigest(),
    })
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    store = _pkg().SnapshotStore(_pkg().runtime(args))
    if args.snapshot_action == "list":
        result = store.list()
        _pkg().emit_result(result, args, view="snapshot_list")
        return 0 if result.get("ok") is True else 1
    if args.snapshot_action == "create":
        result = store.create(args.name, description=args.description)
    elif args.snapshot_action == "restore":
        result = store.restore(args.name)
    else:
        result = store.delete(args.name)
    _pkg().emit_result(result, args)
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
    result = _pkg().runtime(args).status()
    result["recommendedAction"] = _pkg()._status_recommended_action(result)
    _pkg().emit_result(result, args, view="status")
    return 0 if result.get("ok") else 1


def cmd_adb(args: argparse.Namespace) -> int:
    adb_args = list(args.adb_args)
    is_interactive_cmd = bool(
        adb_args in (["shell"], ["logcat"])
        or getattr(args, "interactive", False)
    )
    use_tty = (
        is_interactive_cmd
        and resolve_output_mode(args) == "human"
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    )
    result = _pkg().runtime(args).adb(adb_args, interactive=use_tty)
    if use_tty:
        return 0 if result.get("ok") else int(result.get("returncode") or 1)
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


def cmd_daemon_ensure(args: argparse.Namespace) -> int:
    mgr = _pkg().runtime(args)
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
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_daemon_health(args: argparse.Namespace) -> int:
    result = _pkg().daemon(args).health()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_daemon_install(args: argparse.Namespace) -> int:
    mgr = _pkg().runtime(args)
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
    _pkg().print_json(result)
    return 0 if result["ok"] else 1


def cmd_service(args: argparse.Namespace) -> int:
    from ..remote_service import main as service_main

    return int(service_main(list(getattr(args, "service_args", []))))
