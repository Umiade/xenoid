#!/usr/bin/env python3
"""Resolve an instance's ADB target and prove via read-only challenge it reaches the owned container."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "src"))

from xenoid.backend import RuntimeManager
from xenoid.config import InstanceError, resolve_instance


def _select_unambiguous_instance(explicit: str | None) -> str:
    candidate = (explicit or os.environ.get("XENOID_INSTANCE") or "").strip()
    if candidate:
        return candidate
    instances_dir = ROOT / ".xenoid" / "instances"
    initialized: list[str] = []
    if instances_dir.is_dir():
        for entry in sorted(instances_dir.iterdir()):
            if entry.is_dir() and (entry / "config.json").is_file():
                initialized.append(entry.name)
    if initialized != ["default"]:
        raise InstanceError(
            "ambiguous_instance_selection",
            "explicit XENOID_INSTANCE or --instance is required unless default is the sole initialized instance",
        )
    return "default"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--instance", default=None)
    parser.add_argument("--no-boot-check", action="store_true")
    parser.add_argument("--field", choices=("adbTarget", "containerName", "containerId"), default="adbTarget")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        name = _select_unambiguous_instance(args.instance)
        context, cfg, lease = resolve_instance(name, project_root=ROOT, env={})
        manager = RuntimeManager(context, cfg, lease)
        verified = manager.verify_adb_instance_target(require_booted=not args.no_boot_check)
        verified["containerName"] = lease.container_name
    except InstanceError as exc:
        if args.json:
            print(json.dumps(exc.as_dict(), separators=(",", ":")))
        else:
            print(f"{exc.code}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": "adb_verification_failed", "message": str(exc)}, separators=(",", ":")))
        else:
            print(f"adb_verification_failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(verified, sort_keys=True, separators=(",", ":")))
    else:
        print(verified[args.field])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
