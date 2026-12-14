# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import re
import sys
import time

from .. import __version__
from ..artifacts import ALL_TARGETS, TARGETS
from ..config import (
    InstanceError,
    instance_config_path,
    resolve_instance,
)
from ..util import read_json_file, validate_release_version
from ._common import _pkg


def cmd_linux_binderfs(args: argparse.Namespace) -> int:
    script = args.context.project_root / "scripts" / "setup-linux-binderfs.sh"
    cmd = [str(script)] + (["--dry-run"] if args.dry_run else [])
    proc = _pkg().run_bounded(
        cmd,
        cwd=args.context.project_root,
        env=_pkg().command_env(args),
        deadline=time.monotonic() + 900.0,
        project_root=args.context.project_root,
    )
    result = {"ok": proc.ok, "state": proc.state, "errorCode": proc.error_code, "returncode": proc.returncode, "stdout": proc.stdout_tail, "stderr": proc.stderr_tail}
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_runtime_context(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).make_runtime_context(args.image)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_make_rootfs(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).ensure_rootfs_images()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def _run_artifact_build(
    args: argparse.Namespace,
    targets: tuple[str, ...],
    *,
    force: bool = False,
) -> int:
    environment = _pkg().command_env(args)
    legacy_default = args.project_root / ".xenoid" / "config.json"
    if instance_config_path(args.project_root, args.instance_name).is_file() or (
        args.instance_name == "default" and legacy_default.is_file()
    ):
        context, cfg, lease = resolve_instance(
            args.instance_name,
            project_root=args.project_root,
        )
        environment = _pkg().RuntimeManager(context, cfg, lease).docker_env()
    result = _pkg().ArtifactBuilder(
        args.project_root,
        environment=environment,
    ).ensure(targets, force=force)
    _pkg().print_json(result)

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
        _pkg().print_json(result)
        return 1
    return _pkg()._run_artifact_build(
        args,
        (target,),
        force=bool(getattr(args, "artifact_force", False)),
    )


def cmd_verify_release(args: argparse.Namespace) -> int:
    script = args.project_root / "scripts" / "verify-release.py"
    proc = _pkg().run_bounded(
        [str(script), args.archive],
        cwd=args.project_root,
        env=_pkg().command_env(args),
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
        _pkg().print_json({
            "ok": False,
            "code": "release_version_invalid",
            "error": "release_version_invalid",
        })
        return 2
    if version != __version__:
        _pkg().print_json({
            "ok": False,
            "code": "release_version_mismatch",
            "error": "release_version_mismatch",
            "requestedVersion": version,
            "packageVersion": __version__,
        })
        return 2
    script = args.project_root / "scripts" / "package-release.sh"
    proc = _pkg().run_bounded(
        [str(script), version],
        cwd=args.project_root,
        env={**_pkg().command_env(args), "REL": ""},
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
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_build_all(args: argparse.Namespace) -> int:
    return _pkg()._run_artifact_build(
        args,
        ALL_TARGETS,
        force=bool(getattr(args, "force", False)),
    )


def cmd_runtime_build_image(args: argparse.Namespace) -> int:
    mgr = _pkg().runtime(args)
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
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_profile_deploy_helper(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).deploy_profile_helper(args.path, args.remote_path)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_profile_helper_status(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).profile_helper_status()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_profile_helper_env(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).profile_helper_env()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_profile_helper_dump(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).profile_helper_dump()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_hide_deploy(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).deploy_hide_helper(args.path, args.remote_path)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_netctl_deploy(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).deploy_netctl_helper(args.path, args.remote_path)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_netctl_status(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).netctl_status(args.ifname)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_netctl_set_mac(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).netctl_set_mac(args.mac, args.ifname)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_overlay_status(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).overlay_status()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_cleanup_overlay(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).overlay_cleanup()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_hide_status(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).hide_status()
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_hide_apply(args: argparse.Namespace) -> int:
    policy = read_json_file(args.policy) if args.policy else None
    result = _pkg().bootstrap_client(args).hide_apply(policy)
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_ebpf_build(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).build_shared_protection()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_ebpf_action(args: argparse.Namespace) -> int:
    manager = _pkg().runtime(args)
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
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    from ..mcp_server import main as mcp_main

    return int(mcp_main())


def cmd_mcp_config(args: argparse.Namespace) -> int:
    portable = bool(getattr(args, "portable", False))
    instance_name = getattr(getattr(args, "context", None), "instance_name", None) or args.instance_name
    if portable:
        command = "xenoid-mcp"
        cmd_args: list[str] = []
        env: dict[str, str] = {"XENOID_INSTANCE": instance_name}
    else:
        entry = args.project_root / "xenoid"
        command = str(entry) if entry.is_file() else "xenoid"
        cmd_args = ["mcp", "serve"]
        env = {
            "XENOID_PROJECT": str(args.project_root),
            "XENOID_INSTANCE": instance_name,
        }
    _pkg().print_json({
        "mcpServers": {
            "xenoid": {
                "command": command,
                "args": cmd_args,
                "env": env,
            }
        }
    })
    return 0


def cmd_build_list(args: argparse.Namespace) -> int:
    _pkg().print_json({"ok": True, "targets": list(ALL_TARGETS)})
    return 0


def _target_cli_alias(target: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", target).lower()
