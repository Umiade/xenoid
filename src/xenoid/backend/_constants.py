# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ..archetypes import ArchetypeError, DEFAULT_ARCHETYPE, DeviceArchetype, load_archetype
from ..artifacts import CONSUMER_TARGETS


def _pkg() -> Any:
    return sys.modules["xenoid.backend"]


def _runtime_archetype(runtime_obj: Any) -> DeviceArchetype:
    cfg = getattr(runtime_obj, "cfg", None)
    ctx = getattr(runtime_obj, "context", None)
    arch_id = getattr(cfg, "device_archetype", DEFAULT_ARCHETYPE) if cfg is not None else DEFAULT_ARCHETYPE
    project_root = getattr(ctx, "project_root", None) if ctx is not None else None
    if isinstance(project_root, Path):
        try:
            return load_archetype(arch_id, project_root)
        except ArchetypeError:
            pass
    return load_archetype(arch_id, Path(__file__).resolve().parents[3])


_DAEMON_TRANSPORT_TIMEOUT_SECONDS = 30.0
_ROOTD_PROVISION_TIMEOUT_SECONDS = 30.0
_BOOTSTRAP_SEQUENCE_TIMEOUT_SECONDS = 300.0
_SOFT_REBOOT_TIMEOUT_SECONDS = 180.0
_ROOTD_REMOTE_PATH = "/data/local/tmp/xenoid-rootd"
_ROOTD_LEGACY_PATH = "/data/local/tmp/.netd-helper"
_ROOTD_RUN_DIRECTORY = "/data/local/tmp/xenoid-rootd-run"
_ROOTD_PROCESS_RECORD = f"{_ROOTD_RUN_DIRECTORY}/process.json"
_REGENERATION_RESTART_RECEIPT = "/data/local/tmp/xenoid-profile/regeneration_restart_receipt"
_CONTROL_PLANE_RECORD = "control-plane-v1.json"
_CONTROL_PLANE_SCHEMA = "dev.xenoid.control-plane/v1"
_ROOTD_PROCESS_SCHEMA = "dev.xenoid.rootd-process/v1"
_DAEMON_RUNTIME_PERMISSIONS = (
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.POST_NOTIFICATIONS",
)
_RUNTIME_SCHEMA_LABEL = "dev.xenoid.runtime_schema"
_RUNTIME_INPUT_LABEL = "dev.xenoid.runtime_input_sha256"
_RUNTIME_BOOT_INPUT_LABEL = "dev.xenoid.runtime_boot_input_sha256"
_RUNTIME_BASE_IMAGE_LABEL = "dev.xenoid.runtime_base_image_id"
_CONVERGENCE_ARTIFACT_TARGETS = tuple(
    dict.fromkeys(
        (
            *CONSUMER_TARGETS["runtimeContext"],
            *CONSUMER_TARGETS["liveDeploy"],
        )
    )
)
_CONVERGENCE_REMOTE_ARTIFACTS = {
    "input": ("native/xenoid-input/xenoid-input", "/data/local/tmp/xenoid-input", 0o755),
    "hide": ("native/xenoid-hide/xenoid-hide", "/data/local/tmp/xenoid-hide-helper", 0o755),
    "profile": ("native/xenoid-profile/xenoid-profile", "/data/local/tmp/xenoid-profile-helper", 0o755),
    "rootd": ("native/xenoid-rootd/xenoid-rootd-arm64", _ROOTD_REMOTE_PATH, 0o755),
    "netctl": ("native/xenoid-netctl/xenoid-netctl", "/data/local/tmp/xenoid-netctl", 0o755),
}
_CONVERGENCE_ACCEPTANCE_CHECKS = (
    "container",
    "storage",
    "identity",
    "adb",
    "boot",
    "daemon",
    "rootd",
    "location",
    "keybox",
    "camera",
    "google",
    "proxy",
    "protection",
)
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_UUID4_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_ADB_TUNNEL_RECORD_NAME = "adb-tunnel-v1.json"
_ADB_TUNNEL_LOCK_NAME = "adb-tunnel.lock"
_ADB_TUNNEL_SCHEMA = "dev.xenoid.adb-tunnel/v1"
_ADB_TUNNEL_MAX_RECORD_BYTES = 16384
_ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS = 15.0
_ADB_TUNNEL_STOP_TIMEOUT_SECONDS = 5.0
_ADB_TUNNEL_LOCK_TIMEOUT_SECONDS = 20.0
_ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS = 0.5
_ADB_TUNNEL_POLL_INTERVAL_SECONDS = 0.05
_ADB_TUNNEL_RECORD_KEYS = frozenset(
    {
        "schema",
        "instanceId",
        "endpoint",
        "hostAdbPort",
        "sshArgv",
        "pid",
        "processUid",
        "processStart",
    }
)
_ADB_TUNNEL_FATAL_ERRORS = frozenset(
    {
        "adb_port_conflict",
        "adb_tunnel_argv_mismatch",
        "adb_tunnel_endpoint_conflict",
        "adb_tunnel_endpoint_invalid",
        "adb_tunnel_endpoint_unavailable",
        "adb_tunnel_not_listening",
        "adb_tunnel_ownership_mismatch",
        "adb_tunnel_pid_mismatch",
        "adb_tunnel_port_conflict",
        "adb_tunnel_stale",
        "adb_tunnel_state_invalid",
        "adb_tunnel_unavailable",
        "resource_conflict",
    }
)
_SSH_HOST_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]+$")
_SSH_USER_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
_PROCESS_START_PATTERN = re.compile(r"^[a-z]+:[0-9]+(?:\.[0-9]+)?$")
_LOCAL_SPAWNED_TUNNELS_LOCK = threading.Lock()
_LOCAL_SPAWNED_TUNNELS: set[tuple[int, str]] = set()
_CAMERA_UPLOAD_MIN_BYTES_PER_SECOND = 512 * 1024
_CAMERA_UPLOAD_TIMEOUT_FLOOR_SECONDS = 600
_CAMERA_UPLOAD_TIMEOUT_CAP_SECONDS = 7200
_CAMERA_UPLOAD_SETUP_SECONDS = 300
_KEYBOX_STAGING_PATH = re.compile(
    r"/data/local/tmp/\.keybox-upload-([0-9a-f]{32})"
)
_KEYBOX_STAGE_SCRIPT = """\
set -eu
IFS=' ' read -r token size
[ "${#token}" -eq 32 ]
case "$token" in *[!0-9a-f]*) exit 64;; esac
case "$size" in *[!0-9]*) exit 64;; esac
[ "$size" -gt 0 ]
target="/data/local/tmp/.keybox-upload-${token}"
umask 077
trap 'rm -f "$target"' EXIT HUP INT TERM
cat >"$target"
chmod 0600 "$target"
if [ "$(id -u)" = 0 ]; then chown 2000:2000 "$target"; fi
[ "$(stat -c '%u:%g:%a' "$target")" = "2000:2000:600" ]
[ "$(stat -c %s "$target")" = "$size" ]
trap - EXIT HUP INT TERM
"""
_KEYBOX_CLEANUP_SCRIPT = """\
set -eu
IFS= read -r token
[ "${#token}" -eq 32 ]
case "$token" in *[!0-9a-f]*) exit 64;; esac
rm -f "/data/local/tmp/.keybox-upload-${token}"
"""


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    fix: Optional[str] = None
