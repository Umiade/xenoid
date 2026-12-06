#!/usr/bin/env python3
"""Runtime resource and graphics planning contracts; no Docker daemon required."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from xenoid.backend import RuntimeManager  # noqa: E402
from xenoid.config import InstanceError, new_instance_config  # noqa: E402


def manager(backend="linux-docker", mode="auto", node="", refresh=120):
    instance = object.__new__(RuntimeManager)
    instance.lease = SimpleNamespace(android_adb_port=5555)
    instance.cfg = new_instance_config("phone-a", "01234567-89ab-4cde-8fab-0123456789ab", {
        "backend": backend,
        "gpu_mode": mode,
        "gpu_render_node": node,
        "display_refresh_hz": refresh,
        "memory_mb": 6144,
        "cpus": 4.5,
        "shm_size_mb": 512,
        "pids_limit": 4096,
    })
    return instance


def probe(instance, nodes):
    instance._engine_host_shell = lambda *_args, **_kwargs: subprocess.CompletedProcess(
        ["probe"], 0, stdout="".join(f"{node}\n" for node in nodes), stderr=""
    )


def main():
    linux = manager()
    probe(linux, ["/dev/dri/renderD128"])
    plan = linux.resolve_gpu_plan()
    assert plan["ok"] and plan["mode"] == "host"
    assert plan["devices"] == ["/dev/dri:/dev/dri"]
    assert "androidboot.redroid_gpu_node=/dev/dri/renderD128" in plan["bootArgs"]
    create = linux._container_resource_args()
    assert create[:8] == ["--memory", "6144m", "--cpus", "4.5", "--shm-size", "512m", "--pids-limit", "4096"]
    assert create[8:] == ["--device", "/dev/dri:/dev/dri"]
    boot = linux._android_boot_command()
    assert "androidboot.redroid_fps=120" in boot
    assert "androidboot.display_refresh=120" in boot

    mac = manager("colima-docker", "auto")
    probe(mac, ["/dev/dri/renderD128"])
    assert mac.resolve_gpu_plan()["mode"] == "guest"
    assert "--device" not in mac._container_resource_args()

    forced = manager("linux-docker", "guest")
    probe(forced, ["/dev/dri/renderD128"])
    assert forced.resolve_gpu_plan()["mode"] == "guest"

    missing = manager("linux-docker", "drm")
    probe(missing, [])
    assert missing.resolve_gpu_plan() == {"ok": False, "error": "gpu_device_unavailable"}
    try:
        missing._android_boot_command()
    except InstanceError as error:
        assert error.code == "gpu_device_unavailable"
    else:
        raise AssertionError("drm silently degraded without a render node")

    selected = manager("linux-docker", "drm", "/dev/dri/renderD200")
    probe(selected, ["/dev/dri/renderD128"])
    assert selected.resolve_gpu_plan()["error"] == "gpu_device_unavailable"
    probe(selected, ["/dev/dri/renderD200"])
    assert selected.resolve_gpu_plan()["renderNode"] == "/dev/dri/renderD200"

    refresh = manager("linux-docker", "guest", refresh=60)
    probe(refresh, [])
    assert "androidboot.redroid_fps=60" in refresh._android_boot_command()
    assert "androidboot.display_refresh=60" in refresh._android_boot_command()
    first = refresh._container_resource_identity()
    assert len(first) == 64 and first == refresh._container_resource_identity()
    refresh.cfg = new_instance_config("phone-a", refresh.cfg.instance_id, {"memory_mb": 4096})
    assert first != refresh._container_resource_identity()

    with patch("xenoid.backend.subprocess.run", return_value=subprocess.CompletedProcess(
            ["sysctl"], 0, stdout=str(32 * 1024 ** 3), stderr="")):
        with patch("xenoid.backend.sys.platform", "darwin"), patch.dict("xenoid.backend.os.environ", {}, clear=False):
            import os
            os.environ.pop("XENOID_COLIMA_MEMORY_GB", None)
            assert refresh.colima_memory_gb() == 12
    with patch.dict("xenoid.backend.os.environ", {"XENOID_COLIMA_MEMORY_GB": "16"}):
        assert refresh.colima_memory_gb() == 16
    with patch.dict("xenoid.backend.os.environ", {"XENOID_COLIMA_MEMORY_GB": "7"}):
        try:
            refresh.colima_memory_gb()
        except InstanceError as error:
            assert error.code == "resource_conflict"
        else:
            raise AssertionError("invalid Colima memory accepted")

    print(json.dumps({"ok": True, "schema": "dev.xenoid.runtime-resources-contract/v1", "cases": 11}))


if __name__ == "__main__":
    main()
