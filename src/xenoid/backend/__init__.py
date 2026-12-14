# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from contextlib import contextmanager
import concurrent.futures
import base64
import ctypes
import ctypes.util
import fcntl
import hashlib
import os
import secrets
import signal
import shlex
import subprocess
import json
import lzma
import re
import shutil
import socket
import stat
import struct
import sys
import tarfile
import selectors
import time
import threading
import urllib.request
from urllib.parse import urlparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Mapping, Optional

from ..artifacts import (
    CONSUMER_TARGETS,
    TARGETS,
    ArtifactBuilder,
    ArtifactOutput,
    ArtifactRecord,
    ArtifactSnapshot,
)
from ..config import (
    InstanceContext,
    InstanceError,
    InstanceLease,
    XenoidConfig,
    validate_image_reference,
)
from ..daemon_client import (
    BOOTSTRAP_POLL_TIMEOUT_SECONDS,
    BOOTSTRAP_WORKER_TIMEOUT_MS,
    KEYBOX_MAX_SOURCE_BYTES,
    PROXY_MAX_SOURCE_BYTES,
    DaemonClient,
)
from ..device_identity import (
    DeviceIdentityStore,
    container_epoch,
    IdentityError,
    RegenerationJournal,
    materialize_profile,
    public_identity_state,
    stable_identity_digest,
)
from ..google_services import (
    GOOGLE_LABEL_DATA_COMPAT,
    GOOGLE_LABEL_PROVIDER,
    GOOGLE_LABEL_RELEASE,
    GOOGLE_LABEL_SPEC,
    GOOGLE_RELEASE_SCHEMA_V2,
    MICROG_FAKE_CERT_SHA256,
    MICROG_PLAY_RELEASE,
    MICROG_REAL_CERT_SHA256,
    PROVIDER_MICROG,
    PROVIDER_NONE,
    GoogleBindingStore,
    GoogleServicesError,
    ReleaseSpec,
    base_status,
    binding_matches,
    capability_model,
    expected_binding_identity,
    factory_components,
    load_release_spec,
    public_binding,
    quick_validate_assets,
    resolve_google_runtime_spec,
    transition_decision,
)
from ..storage import (
    CANONICAL_DATA_SIZE_BYTES,
    DATA_IMAGE_NAME,
    ROOTFS_IMAGE_NAME,
    StorageError,
    StorageStateStore,
    backup_image_name,
    parse_storage_result,
    public_storage_state,
)
from ..archetypes import ArchetypeError, DEFAULT_ARCHETYPE, DeviceArchetype, load_archetype, resolve_archetype_path
from ..runtime_image import RuntimeImageBuilder
from ..protection import SharedProtectionManager
from ..process import run_bounded
from ..operation_lock import instance_operation_lock as _instance_operation_lock
from ..util import bounded_timeout, host_info, run, validate_release_version, which

from ._constants import (
    Check,
    _ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS,
    _ADB_TUNNEL_FATAL_ERRORS,
    _ADB_TUNNEL_LOCK_NAME,
    _ADB_TUNNEL_LOCK_TIMEOUT_SECONDS,
    _ADB_TUNNEL_MAX_RECORD_BYTES,
    _ADB_TUNNEL_POLL_INTERVAL_SECONDS,
    _ADB_TUNNEL_RECORD_KEYS,
    _ADB_TUNNEL_RECORD_NAME,
    _ADB_TUNNEL_SCHEMA,
    _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
    _ADB_TUNNEL_STOP_TIMEOUT_SECONDS,
    _BOOTSTRAP_SEQUENCE_TIMEOUT_SECONDS,
    _CAMERA_UPLOAD_MIN_BYTES_PER_SECOND,
    _CAMERA_UPLOAD_SETUP_SECONDS,
    _CAMERA_UPLOAD_TIMEOUT_CAP_SECONDS,
    _CAMERA_UPLOAD_TIMEOUT_FLOOR_SECONDS,
    _CONTROL_PLANE_RECORD,
    _CONTROL_PLANE_SCHEMA,
    _CONVERGENCE_ACCEPTANCE_CHECKS,
    _CONVERGENCE_ARTIFACT_TARGETS,
    _CONVERGENCE_REMOTE_ARTIFACTS,
    _DAEMON_RUNTIME_PERMISSIONS,
    _DAEMON_TRANSPORT_TIMEOUT_SECONDS,
    _KEYBOX_CLEANUP_SCRIPT,
    _KEYBOX_STAGE_SCRIPT,
    _KEYBOX_STAGING_PATH,
    _LOCAL_SPAWNED_TUNNELS,
    _LOCAL_SPAWNED_TUNNELS_LOCK,
    _PROCESS_START_PATTERN,
    _REGENERATION_RESTART_RECEIPT,
    _ROOTD_LEGACY_PATH,
    _ROOTD_PROCESS_RECORD,
    _ROOTD_PROCESS_SCHEMA,
    _ROOTD_PROVISION_TIMEOUT_SECONDS,
    _ROOTD_REMOTE_PATH,
    _ROOTD_RUN_DIRECTORY,
    _RUNTIME_BASE_IMAGE_LABEL,
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _SHA256_PATTERN,
    _SOFT_REBOOT_TIMEOUT_SECONDS,
    _SSH_HOST_PATTERN,
    _SSH_USER_PATTERN,
    _UUID4_PATTERN,
    _runtime_archetype,
)
from .tunnel import (
    TunnelMixin,
    _DARWIN_PROCESS_LIBS,
    _ProcessIdentity,
    _parse_ssh_docker_endpoint,
    _build_adb_tunnel_ssh_argv,
    _pid_exists,
    _load_darwin_process_libs,
    _inspect_live_process_darwin,
    _parse_linux_proc_stat,
    _inspect_live_process_linux,
    _inspect_live_process,
    _tcp_loopback_port_listening,
    _tcp_loopback_port_available,
    _reap_child_nohang,
    _strict_json_object,
)
from .engine import EngineMixin
from .image import ImageMixin
from .protection import ProtectionMixin
from .storage import (
    StorageMixin,
    _encode_protobuf_varint,
    _encode_android_persistent_properties,
)
from .container import ContainerMixin
from .google import (
    GoogleMixin,
    _google_identity_capability_model,
)
from .observe import ObserveMixin
from .adb_staging import (
    AdbStagingMixin,
    _camera_upload_timeout_seconds,
)
from .bootstrap import BootstrapMixin
from .deploy import DeployMixin
from .proxy import ProxyMixin


class RuntimeManager(
    TunnelMixin,
    EngineMixin,
    ImageMixin,
    ProtectionMixin,
    StorageMixin,
    ContainerMixin,
    GoogleMixin,
    ObserveMixin,
    AdbStagingMixin,
    BootstrapMixin,
    DeployMixin,
    ProxyMixin,
):
    def __init__(
        self,
        context: InstanceContext,
        cfg: XenoidConfig,
        lease: InstanceLease,
    ):
        self.context = context
        self.cfg = cfg
        self.lease = lease
        self._pending_proxy_restore: Optional[
            tuple[str, bytearray, bool, str, bool, bool]
        ] = None
        self._artifact_stages: dict[str, tempfile.TemporaryDirectory[str]] = {}
        self._selected_runtime_image: Optional[dict[str, Any]] = None
        self._shared_protection: Optional[SharedProtectionManager] = None
        self._shared_protection_capability: Optional[str] = None
        self._cached_daemon_client: Optional[DaemonClient] = None
        self._last_artifact_builder: Optional[ArtifactBuilder] = None
        self._last_status_observation: Optional[dict[str, Any]] = None
        self._docker_inspect_cache: Optional[
            dict[tuple[str, str], tuple[Optional[dict[str, Any]], Any]]
        ] = None
        self._docker_inspect_depth = 0
        self._docker_inspect_lock = threading.RLock()
        self.cancellation_event: Any = None
        self.ensure_instance_lease()

    @contextmanager
    def _observation_cache(self) -> Iterator[None]:
        """Deduplicate Docker inspect calls within one read-only observation pass."""
        with self._docker_inspect_lock:
            self._docker_inspect_depth += 1
            if self._docker_inspect_cache is None:
                self._docker_inspect_cache = {}
        try:
            yield
        finally:
            with self._docker_inspect_lock:
                self._docker_inspect_depth = max(0, self._docker_inspect_depth - 1)
                if self._docker_inspect_depth == 0:
                    self._docker_inspect_cache = None

    def _invalidate_runtime_caches(self) -> None:
        with self._docker_inspect_lock:
            if self._docker_inspect_cache is not None:
                self._docker_inspect_cache.clear()
        client = getattr(self, "_cached_daemon_client", None)
        if client is not None:
            client._clear_token()
            self._cached_daemon_client = None
        self._last_status_observation = None

    def ensure_instance_lease(self) -> InstanceLease:
        validated_lease = InstanceLease.from_dict(asdict(self.lease))
        if validated_lease != self.lease:
            raise InstanceError("resource_conflict", "instance lease validation failed")
        if (
            self.context.instance_name != self.cfg.instance_name
            or self.context.instance_id != self.cfg.instance_id
            or self.context.instance_name != self.lease.instance_name
            or self.context.instance_id != self.lease.instance_id
        ):
            raise InstanceError(
                "instance_identity_mismatch",
                "runtime inputs belong to different instances",
            )
        if self.context.resource_tag != self.lease.resource_tag:
            raise InstanceError(
                "instance_tag_collision",
                "runtime resource tag does not match instance identity",
            )
        if self.lease.state != "committed":
            raise InstanceError("resource_conflict", "instance lease is not committed")
        if self.cfg.android_adb_port != self.lease.android_adb_port:
            raise InstanceError(
                "resource_conflict",
                "Android ADB port does not match instance lease",
            )
        expected_config_path = (
            self.context.project_root
            / ".xenoid"
            / "instances"
            / self.context.instance_name
            / "config.json"
        )
        if self.context.config_path != expected_config_path:
            raise InstanceError(
                "instance_identity_mismatch",
                "runtime config path does not match instance identity",
            )
        if (
            self.context.state_root.name != self.context.instance_id
            or self.context.state_root.parent.name != "instances"
        ):
            raise InstanceError(
                "instance_identity_mismatch",
                "runtime state path does not match instance identity",
            )
        return self.lease

    def legacy_token_migration_pending(self) -> bool:
        """Observe obsolete host token entries without reading or deleting them."""
        for name in ("daemon.token", "rootd.token"):
            try:
                (self.context.state_root / name).lstat()
                return True
            except FileNotFoundError:
                continue
            except OSError:
                return True
        return False

    def migrate_legacy_token_state(self) -> dict[str, Any]:
        """Unlink obsolete host token entries from one strictly owned state root."""
        root = self.context.state_root
        uid = os.getuid()
        for directory, exact_mode in (
            (root.parent.parent, None),
            (root.parent, None),
            (root, 0o700),
        ):
            try:
                info = directory.lstat()
                resolved = directory.resolve(strict=True)
            except OSError as exc:
                raise InstanceError(
                    "legacy_token_state_invalid",
                    "legacy token state directory is unsafe",
                ) from exc
            mode = stat.S_IMODE(info.st_mode)
            if (
                not stat.S_ISDIR(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or info.st_uid != uid
                or resolved != directory.absolute()
                or exact_mode is not None
                and mode != exact_mode
                or exact_mode is None
                and mode & 0o022
            ):
                raise InstanceError(
                    "legacy_token_state_invalid",
                    "legacy token state directory is unsafe",
                )
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(root, flags)
        except OSError as exc:
            raise InstanceError(
                "legacy_token_state_invalid",
                "legacy token state directory is unsafe",
            ) from exc
        removed = 0
        try:
            opened = os.fstat(descriptor)
            expected = root.lstat()
            if (
                opened.st_dev != expected.st_dev
                or opened.st_ino != expected.st_ino
                or not stat.S_ISDIR(opened.st_mode)
                or opened.st_uid != uid
                or stat.S_IMODE(opened.st_mode) != 0o700
            ):
                raise InstanceError(
                    "legacy_token_state_invalid",
                    "legacy token state directory changed",
                )
            for name in ("daemon.token", "rootd.token"):
                try:
                    os.unlink(name, dir_fd=descriptor)
                    removed += 1
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise InstanceError(
                        "legacy_token_state_invalid",
                        "legacy token entry could not be removed safely",
                    ) from exc
            if removed:
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return {"ok": True, "removed": removed}

    def instance_operation_lock(
        self,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> Iterator[None]:
        """Return the one instance mutation lock used by convergence.

        The executor holds this context for the complete operation.  Low-level
        hooks deliberately do not acquire a second lock or invoke a command
        dispatcher.
        """
        return _instance_operation_lock(
            self.context.state_root,
            timeout_seconds=timeout_seconds,
        )

    def _artifact_consumer_root(
        self,
        consumer: str | tuple[str, ...],
    ) -> Path:
        key = consumer if isinstance(consumer, str) else ",".join(consumer)
        existing = self._artifact_stages.get(key)
        if existing is not None:
            return Path(existing.name)
        temporary = tempfile.TemporaryDirectory(prefix="xenoid-artifacts-")
        destination = Path(temporary.name)
        try:
            builder = ArtifactBuilder(self.context.project_root, environment=self.docker_env())
            snapshot = builder.snapshot(consumer)
            builder.stage(snapshot, destination)
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            temporary.cleanup()
            raise InstanceError(
                "artifact_snapshot_invalid",
                "validated artifact snapshot is unavailable",
            ) from exc
        self._artifact_stages[key] = temporary
        return destination

    def _artifact_output(
        self,
        consumer: str | tuple[str, ...],
        relative: str,
    ) -> Path:
        path = self._artifact_consumer_root(consumer) / relative
        try:
            state = path.lstat()
        except OSError as exc:
            raise InstanceError(
                "artifact_snapshot_invalid",
                "validated artifact output is unavailable",
            ) from exc
        if stat.S_ISLNK(state.st_mode) or not stat.S_ISREG(state.st_mode):
            raise InstanceError(
                "artifact_snapshot_invalid",
                "validated artifact output is invalid",
            )
        return path
