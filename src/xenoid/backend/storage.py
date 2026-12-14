# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import shlex
import stat
from typing import Any, Mapping, Optional

from ..archetypes import DEFAULT_ARCHETYPE, resolve_archetype_path
from ..config import InstanceError
from ..device_identity import IdentityError
from ..google_services import GoogleServicesError
from ..storage import (
    CANONICAL_DATA_SIZE_BYTES,
    DATA_IMAGE_NAME,
    ROOTFS_IMAGE_NAME,
    StorageError,
    StorageStateStore,
)

from ._constants import _pkg, _runtime_archetype


def _encode_protobuf_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative varint")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _encode_android_persistent_properties(properties: Mapping[str, str]) -> bytes:
    """Encode AOSP android.init.PersistentProperties protobuf wire bytes."""
    encoded = bytearray()
    for name, value in sorted(properties.items()):
        name_bytes = str(name).encode("utf-8")
        value_bytes = str(value).encode("utf-8")
        record = (
            b"\x0a"
            + _pkg()._encode_protobuf_varint(len(name_bytes))
            + name_bytes
            + b"\x12"
            + _pkg()._encode_protobuf_varint(len(value_bytes))
            + value_bytes
        )
        encoded.extend(b"\x0a")
        encoded.extend(_pkg()._encode_protobuf_varint(len(record)))
        encoded.extend(record)
    return bytes(encoded)


class StorageMixin:
    def _inspect_volume_image(
        self,
        volume: dict[str, Any],
        image_name: str = "xenoid-data.img",
    ) -> dict[str, Any]:
        mountpoint = volume.get("Mountpoint")
        if (
            volume.get("Driver") != "local"
            or not isinstance(mountpoint, str)
            or not mountpoint.startswith("/")
            or "\n" in mountpoint
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", image_name) is None
        ):
            return {
                "ok": False,
                "error": "storage_image_invalid",
                "message": "Docker volume mountpoint is invalid",
            }
        path = f"{mountpoint.rstrip('/')}/{image_name}"
        quoted = shlex.quote(path)
        command = (
            f"set -eu; p={quoted}; "
            "[ -f \"$p\" ] && [ ! -L \"$p\" ] && [ -s \"$p\" ]; "
            "[ \"$(blkid -p -s TYPE -o value -- \"$p\" 2>/dev/null)\" = ext4 ]; "
            "set -- $(tune2fs -l \"$p\" 2>/dev/null | awk -F: "
            "'/Block count:/ {gsub(/[[:space:]]/,\"\",$2); c=$2} "
            "/Block size:/ {gsub(/[[:space:]]/,\"\",$2); s=$2} END {print c,s}'); "
            "[ \"$#\" -eq 2 ] && [ \"$1\" -gt 0 ] && [ \"$2\" -gt 0 ]; "
            "fs_bytes=$(($1 * $2)); "
            "set -- $(df -B1 --output=size,avail \"$p\" | awk 'NR==2 {print $1,$2}'); "
            "[ \"$#\" -eq 2 ] && [ \"$1\" -gt 0 ] && [ \"$2\" -ge 0 ]; "
            "printf 'XENOID_DATA_UUID=%s\\n' "
            "\"$(blkid -p -s UUID -o value -- \"$p\" | tr A-F a-f)\"; "
            "printf 'XENOID_DATA_LOGICAL_SIZE=%s\\n' \"$(stat -c %s -- \"$p\")\"; "
            "printf 'XENOID_DATA_FILESYSTEM_SIZE=%s\\n' \"$fs_bytes\"; "
            "printf 'XENOID_DATA_ALLOCATED_SIZE=%s\\n' "
            "\"$(( $(stat -c %b -- \"$p\") * 512 ))\"; "
            "printf 'XENOID_DATA_BACKING_TOTAL=%s\\n' \"$1\"; "
            "printf 'XENOID_DATA_BACKING_AVAILABLE=%s\\n' \"$2\""
        )
        proc = self._engine_host_shell(command)
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": "storage_image_invalid",
                "message": "persistent data image is missing or invalid",
                "returncode": proc.returncode,
            }
        try:
            geometry = _pkg().parse_storage_result(proc.stdout)
        except StorageError as exc:
            return exc.as_dict()
        warning_threshold = max(
            5 * 1024 * 1024 * 1024,
            geometry["backingTotalBytes"] // 10,
        )
        pressure = geometry["backingAvailableBytes"] <= warning_threshold
        return {
            "ok": True,
            **geometry,
            "image": image_name,
            "backingPressure": pressure,
            **(
                {
                    "warning": (
                        "Docker backing storage is low; free host or VM disk space "
                        "before write-heavy Android workloads"
                    )
                }
                if pressure
                else {}
            ),
        }

    def _canonical_fingerprint_profile(self) -> Optional[dict[str, Any]]:
        try:
            canonical = resolve_archetype_path(
                getattr(self.cfg, "device_archetype", DEFAULT_ARCHETYPE),
                self.context.project_root,
            )
        except Exception:
            return None
        try:
            info = canonical.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or not 0 < info.st_size <= 256 * 1024
            ):
                return None
            profile = json.loads(canonical.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        if (
            not isinstance(profile, dict)
            or profile.get("schema") != "dev.xenoid.fingerprint/v1"
        ):
            return None
        return profile

    def _prepare_fresh_data_seed(self) -> dict[str, str]:
        """Prepare canonical, fixed identity before the first /data image publication."""
        profile = self._canonical_fingerprint_profile()
        if profile is None:
            raise IdentityError("device_profile_required", "canonical Raven profile is unavailable")
        identity_store = _pkg().DeviceIdentityStore(self.context)
        identity_state = identity_store.load()
        if identity_state is None:
            identity_state = identity_store.initialize(imei_tac=_runtime_archetype(self).imei_tac)
        boot = identity_store.seed_next_boot()
        boot_id = str(boot["bootId"])
        stable_digest = _pkg().stable_identity_digest(identity_state["stable"])
        statfs_fsid = hashlib.sha256(
            f"xenoid-fresh-statfs-fsid/v1:{self.context.instance_id}:{stable_digest}".encode(
                "ascii"
            )
        ).hexdigest()[:16]
        if int(statfs_fsid, 16) == 0:
            statfs_fsid = "0000000000000001"
        drm_id = hashlib.sha256(
            f"xenoid-fresh-drm-id/v1:{self.context.instance_id}:{stable_digest}".encode(
                "ascii"
            )
        ).hexdigest()[:32]
        effective = _pkg().materialize_profile(profile, identity_state, boot)
        effective_bytes = json.dumps(
            effective,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        seed: dict[str, str] = {
            "bootId": boot_id,
            "statfsFsid": statfs_fsid,
            "drmId": drm_id,
            "effectiveJsonB64": base64.b64encode(effective_bytes).decode("ascii"),
        }
        persist_props: dict[str, str] = {
            "persist.xenoid.radio.imei": str(identity_state["stable"]["imei"]),
            "persist.xenoid.radio.imeisv": str(identity_state["stable"]["imeisv"]),
            "persist.xenoid.drm.id": drm_id,
        }
        from ..cellular import encode_profile_v1
        from ..location import DEFAULT_COUNTRY, LocationStateStore

        location_store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
        loc_state, _ = location_store.ensure(self.context.instance_id, DEFAULT_COUNTRY)
        if loc_state.get("active") is not None:
            raise IdentityError("device_boot_seed_failed", "fresh data cannot replace an active location identity")
        if loc_state.get("pending") is None:
            loc_state, _ = location_store.set_desired(str(loc_state["desiredCountry"]))
        loc_profile = location_store.target_profile(loc_state)
        seed["locationProfileB64"] = base64.b64encode(encode_profile_v1(loc_profile)).decode("ascii")
        persist_props.update({
            "persist.sys.locale": loc_profile["locale"][0],
            "persist.sys.timezone": loc_profile["timezone"],
            "persist.xenoid.radio.lte_band": str(loc_profile["cell"]["band"]),
            "persist.xenoid.radio.lte_bandwidth_khz": str(loc_profile["cell"]["bandwidthKhz"]),
            "persist.xenoid.radio.profile_digest": loc_profile["identityDigest"],
        })
        persist_bytes = _pkg()._encode_android_persistent_properties(persist_props)
        seed["persistPropsB64"] = base64.b64encode(persist_bytes).decode("ascii")
        return seed

    def _finalize_fresh_location_preseed(self) -> None:
        """Arm the offline-staged location against the pre-container epoch."""
        identity = _pkg().DeviceIdentityStore(self.context).load()
        if identity is None or identity.get("active") is not None:
            return
        from ..location import LocationError, LocationStateStore

        store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
        state = store.load()
        if state is None or state.get("active") is not None or state.get("pending") is None:
            raise LocationError("location_state_invalid")
        pending = state["pending"]
        if pending["phase"] == "new":
            store.mark_staged("0" * 64)
            store.arm_restart()
        elif pending["phase"] == "staged" and pending["stagedRuntimeEpoch"] == "0" * 64:
            store.arm_restart()
        elif pending["phase"] != "armed" or pending["restartFromEpoch"] != "0" * 64:
            raise LocationError("location_phase_invalid")

    def _run_storage_image_action(
        self,
        action: str,
        *,
        expected_uuid: str = "",
        transaction_id: str = "",
        legacy_volume: str = "",
        backup_image: str = "",
        backup_uuid: str = "",
        expected_rootfs_uuid: str = "",
        seed_boot_id: str = "",
        seed_statfs_fsid: str = "",
        seed_effective_json_b64: str = "",
        seed_location_profile_b64: str = "",
        seed_persist_props_b64: str = "",
        seed_drm_id: str = "",
    ) -> dict[str, Any]:
        try:
            runtime_image = self.selected_runtime_image()
        except (GoogleServicesError, InstanceError, OSError, RuntimeError, ValueError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "runtime_image_required"),
                "message": str(exc),
            }
        script = self.context.project_root / "scripts" / "make-rootfs-image.sh"
        command = [
            str(script),
            str(runtime_image["derivedTag"]),
            self.lease.volume_name,
            "3072",
            str(CANONICAL_DATA_SIZE_BYTES),
            action,
            expected_uuid or "-",
            transaction_id or "-",
            legacy_volume or "-",
            backup_image or "-",
            backup_uuid or "-",
            self.cfg.google_services_provider,
            expected_rootfs_uuid or "-",
        ]
        if any(
            (
                seed_boot_id,
                seed_statfs_fsid,
                seed_effective_json_b64,
                seed_location_profile_b64,
                seed_persist_props_b64,
                seed_drm_id,
            )
        ):
            command.extend(
                [
                    seed_boot_id or "-",
                    seed_statfs_fsid or "-",
                    seed_effective_json_b64 or "-",
                    seed_location_profile_b64 or "-",
                    seed_persist_props_b64 or "-",
                    seed_drm_id or "-",
                ]
            )
        env = self.engine_script_env()
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            env["XENOID_ENGINE_SSH"] = ssh_cmd[-1]
            if "-p" in ssh_cmd:
                env["XENOID_ENGINE_SSH_PORT"] = ssh_cmd[ssh_cmd.index("-p") + 1]
        proc = _pkg().run(command, timeout=1800, env=env)
        result: dict[str, Any] = {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "runtimeImage": {
                "imageId": runtime_image["imageId"],
                "inputSha256": runtime_image["inputSha256"],
                "bootInputSha256": runtime_image["bootInputSha256"],
            },
        }
        if proc.returncode != 0:
            storage_failure = 41 <= proc.returncode <= 60
            capacity_failure = proc.returncode == 61
            backing_full = proc.returncode == 62 or "No space left on device" in (
                f"{proc.stdout}\n{proc.stderr}"
            )
            result.update({
                "error": (
                    "storage_backing_full"
                    if backing_full
                    else (
                        "storage_image_invalid"
                        if storage_failure
                        else (
                            "rootfs_capacity_insufficient"
                            if capacity_failure
                            else "rootfs_image_build_failed"
                        )
                    )
                ),
                "message": (
                    "Docker backing filesystem is full; free host or VM disk space"
                    if backing_full
                    else (
                        "persistent data image operation failed"
                        if storage_failure
                        else (
                            "generated rootfs capacity is insufficient"
                            if capacity_failure
                            else "rootfs image preparation failed"
                        )
                    )
                ),
            })
            return result
        try:
            geometry = _pkg().parse_storage_result(proc.stdout, require_rootfs=True)
        except StorageError as exc:
            return {**result, **exc.as_dict(), "ok": False}
        try:
            verified_runtime = self.selected_runtime_image(refresh=True)
        except (GoogleServicesError, InstanceError, OSError, RuntimeError, ValueError) as exc:
            return {
                **result,
                "ok": False,
                "error": getattr(exc, "code", "runtime_image_input_changed"),
                "message": "runtime image identity changed during rootfs preparation",
            }
        if verified_runtime.get("imageId") != runtime_image.get("imageId"):
            return {
                **result,
                "ok": False,
                "error": "runtime_image_input_changed",
                "message": "runtime image identity changed during rootfs preparation",
            }
        result.update({
            **geometry,
            "action": action,
        })
        return result

    def _run_boot_identity_seed(self, boot_id: str) -> dict[str, Any]:
        script = self.context.project_root / "runtime" / "engine" / "seed-boot-identity.sh"
        command = [str(script), self.lease.volume_name, boot_id]
        env = self.engine_script_env()
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            env["XENOID_ENGINE_SSH"] = ssh_cmd[-1]
            if "-p" in ssh_cmd:
                env["XENOID_ENGINE_SSH_PORT"] = ssh_cmd[ssh_cmd.index("-p") + 1]
        proc = _pkg().run(command, timeout=900, env=env)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "skipped": "XENOID_BOOT_SEED=skipped" in proc.stdout,
        }

    def _seed_boot_identity_into_image(self) -> dict[str, Any]:
        """Pre-seed boot-scoped identity into the data image of a container that
        is about to be created, so the zygote boot snapshot matches the values
        the identity store applies after boot (single writer for all recreates).
        """
        store = _pkg().DeviceIdentityStore(self.context)
        try:
            state = store.load()
            if state is None:
                return {"ok": True, "skipped": True, "reason": "device_identity_uninitialized"}
            seeded = store.seed_next_boot()
        except IdentityError as exc:
            return exc.as_dict()
        result = self._run_boot_identity_seed(str(seeded["bootId"]))
        if not result.get("ok"):
            return {
                "ok": False,
                "error": "device_boot_seed_failed",
                "message": "cannot pre-seed boot identity into the persistent data image",
                "imageAction": result,
            }
        return {"ok": True, "skipped": bool(result.get("skipped"))}

    def _legacy_engine_record(self) -> Optional[dict[str, str]]:
        path = self.context.state_root / "legacy-engine.json"
        try:
            info = path.lstat()
            if not path.is_file() or info.st_mode & 0o077:
                raise StorageError(
                    "storage_legacy_invalid",
                    "legacy engine state permissions are unsafe",
                )
            raw = json.loads(path.read_text())
        except FileNotFoundError:
            return None
        except StorageError:
            raise
        except (OSError, ValueError, UnicodeError) as exc:
            raise StorageError(
                "storage_legacy_invalid",
                "legacy engine state is invalid",
            ) from exc
        if not isinstance(raw, dict):
            raise StorageError("storage_legacy_invalid", "legacy engine state is invalid")
        volume_name = raw.get("android_data_volume")
        container_name = raw.get("container_name", "")
        pattern = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
        if (
            not isinstance(volume_name, str)
            or re.fullmatch(pattern, volume_name) is None
            or not isinstance(container_name, str)
            or (container_name and re.fullmatch(pattern, container_name) is None)
        ):
            raise StorageError("storage_legacy_invalid", "legacy engine identity is invalid")
        if volume_name == self.lease.volume_name:
            return None
        return {"volumeName": volume_name, "containerName": container_name}

    def _volume_attachments(
        self,
        volume_name: str,
    ) -> tuple[Optional[list[tuple[str, str]]], dict[str, Any]]:
        proc = _pkg().run(
            [
                *self.docker_base_cmd(),
                "ps",
                "-a",
                "--filter",
                f"volume={volume_name}",
                "--format",
                "{{.ID}}\t{{.Names}}",
            ],
            env=self.docker_env(),
        )
        if proc.returncode != 0:
            return None, {
                "ok": False,
                "error": "engine_unavailable",
                "message": "cannot inspect legacy volume attachments",
            }
        rows: list[tuple[str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 1)
            if len(parts) != 2 or not parts[0] or not parts[1]:
                return None, {
                    "ok": False,
                    "error": "storage_legacy_invalid",
                    "message": "legacy volume attachment identity is invalid",
                }
            rows.append((parts[0], parts[1]))
        return rows, {"ok": True}

    def _storage_error(self, code: str, message: str, **details: Any) -> dict[str, Any]:
        return {"ok": False, "error": code, "message": message, **details}

    def _cleanup_committed_rootfs_backup(
        self,
        store: StorageStateStore,
        state: Mapping[str, Any],
    ) -> dict[str, Any]:
        backup = state.get("backupRootfsImage")
        if not isinstance(backup, str) or not backup:
            return dict(state)
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        mountpoint = volume.get("Mountpoint") if isinstance(volume, Mapping) else None
        if not isinstance(mountpoint, str) or not mountpoint.startswith("/"):
            raise StorageError(
                "storage_image_invalid",
                "cannot locate committed rootfs backup",
            )
        rootfs = self._inspect_volume_image(
            dict(volume),
            image_name=ROOTFS_IMAGE_NAME,
        )
        source_marker = self._engine_host_shell(
            "cat "
            + shlex.quote(
                f"{mountpoint.rstrip('/')}/xenoid-rootfs.img.source.sha256"
            )
        )
        if (
            rootfs.get("ok") is not True
            or rootfs.get("filesystemUuid") != state["rootfsFilesystemUuid"]
            or rootfs.get("logicalSizeBytes") != state["observedRootfsSizeBytes"]
            or source_marker.returncode != 0
            or str(source_marker.stdout or "").strip()
            != state["rootfsSourceSha256"]
        ):
            raise StorageError(
                "storage_identity_mismatch",
                "committed rootfs changed before backup cleanup",
            )
        path = f"{mountpoint.rstrip('/')}/{backup}"
        command = (
            "set -eu; p="
            + shlex.quote(path)
            + "; if [ ! -e \"$p\" ]; then exit 0; fi; "
            + "[ -f \"$p\" ] && [ ! -L \"$p\" ] && [ -s \"$p\" ]; "
            + "[ \"$(blkid -p -s TYPE -o value -- \"$p\")\" = ext4 ]; "
            + "[ \"$(blkid -p -s UUID -o value -- \"$p\" | tr A-F a-f)\" = "
            + shlex.quote(str(state["backupRootfsFilesystemUuid"]))
            + " ]; [ \"$(stat -c %s -- \"$p\")\" = "
            + shlex.quote(str(state["backupRootfsSizeBytes"]))
            + " ]; rm -- \"$p\"; sync -f "
            + shlex.quote(mountpoint)
        )
        removed = self._engine_host_shell(command)
        if removed.returncode != 0:
            raise StorageError(
                "storage_image_invalid",
                "committed rootfs backup cleanup failed",
            )
        return store.clear_rootfs_backup(state)

    def _storage_growth_container(
        self,
    ) -> tuple[Optional[dict[str, Any]], dict[str, Any]]:
        attachments, status = self._volume_attachments(self.lease.volume_name)
        if attachments is None:
            return None, status
        if not attachments:
            return None, {"ok": True, "attached": False}
        if (
            len(attachments) != 1
            or attachments[0][1] != self.lease.container_name
        ):
            return None, self._storage_error(
                "storage_foreign_attachment",
                "data volume has a foreign container attachment",
                attachments=[
                    {"id": container_id, "name": name}
                    for container_id, name in attachments
                ],
            )
        container, _ = self._inspect_docker_object(
            "container",
            attachments[0][0],
        )
        if (
            not isinstance(container, dict)
            or not container
            or not self._container_has_lease_owner(container)
        ):
            return None, self._storage_error(
                "storage_foreign_attachment",
                "attached container is not owned by this instance",
            )
        return container, {"ok": True, "attached": True}

    def _converge_storage_growth(
        self,
        store: StorageStateStore,
        state: Mapping[str, Any],
        image: Mapping[str, Any],
    ) -> dict[str, Any]:
        container, attachment = self._storage_growth_container()
        if attachment.get("ok") is not True:
            return attachment
        proxy = (
            self._capture_proxy_desired_for_update()
            if container is not None
            else {"ok": True, "captured": False, "configured": False}
        )
        if proxy.get("ok") is not True:
            return self._storage_error(
                "proxy_state_backup_failed",
                "cannot preserve proxy desired state before storage growth",
                proxyDesired=proxy,
            )
        try:
            if state["state"] == "committed":
                pending = store.pending(
                    str(state["source"]),
                    filesystem_uuid=str(image["filesystemUuid"]),
                    observed_logical_size_bytes=int(image["logicalSizeBytes"]),
                    observed_filesystem_size_bytes=int(image["filesystemSizeBytes"]),
                    host_allocated_bytes=int(image["allocatedBytes"]),
                    rootfs_image=str(state["rootfsImage"]),
                    rootfs_filesystem_uuid=str(state["rootfsFilesystemUuid"]),
                    rootfs_source_sha256=str(state["rootfsSourceSha256"]),
                    observed_rootfs_size_bytes=int(state["observedRootfsSizeBytes"]),
                    legacy_volume=str(state["legacyVolume"]),
                    legacy_filesystem_uuid=str(state["legacyFilesystemUuid"]),
                    backup_image=str(state["backupImage"]),
                    backup_filesystem_uuid=str(state["backupFilesystemUuid"]),
                    backup_size_bytes=int(state["backupSizeBytes"]),
                    backup_rootfs_image=str(state["backupRootfsImage"]),
                    backup_rootfs_filesystem_uuid=str(
                        state["backupRootfsFilesystemUuid"]
                    ),
                    backup_rootfs_size_bytes=int(state["backupRootfsSizeBytes"]),
                    growth=True,
                )
            else:
                pending = dict(state)
        except (StorageError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StorageError):
                return exc.as_dict()
            return self._storage_error(
                "storage_state_invalid",
                "cannot begin storage growth transaction",
            )
        removal: dict[str, Any] = {
            "ok": True,
            "skipped": True,
            "reason": "data volume is detached",
        }
        if container is not None:
            removal = self._remove_owned_container(container)
            if removal.get("ok") is not True:
                return self._storage_error(
                    str(removal.get("error") or "container_remove_failed"),
                    "owned container could not be removed for storage growth",
                    storage=_pkg().public_storage_state(
                        pending,
                        healthy=False,
                        error="storage_transaction_pending",
                    ),
                    containerRemoval=removal,
                )
        action = self._run_storage_image_action(
            "grow",
            expected_uuid=str(pending["filesystemUuid"]),
            transaction_id=str(pending["transactionId"]),
            expected_rootfs_uuid=str(pending["rootfsFilesystemUuid"]),
        )
        if (
            action.get("ok") is not True
            or action.get("filesystemUuid") != pending["filesystemUuid"]
            or action.get("logicalSizeBytes") != CANONICAL_DATA_SIZE_BYTES
            or action.get("filesystemSizeBytes") != CANONICAL_DATA_SIZE_BYTES
        ):
            code = str(action.get("error") or "storage_identity_mismatch")
            return self._storage_error(
                code,
                str(action.get("message") or "data image growth verification failed"),
                storage=_pkg().public_storage_state(pending, healthy=False, error=code),
                imageAction=action,
                containerRemoval=removal,
            )
        try:
            committed = store.commit(pending, action)
            committed = self._cleanup_committed_rootfs_backup(store, committed)
        except (StorageError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StorageError):
                return exc.as_dict()
            return self._storage_error(
                "storage_state_invalid",
                "cannot commit storage growth transaction",
            )
        return {
            "ok": True,
            "volume": {"ok": True, "exists": True},
            "proxyDesiredBeforeGrowth": proxy,
            "containerRemoval": removal,
            "imageAction": action,
            "storage": _pkg().public_storage_state(committed, healthy=True),
        }

    def ensure_instance_storage(
        self,
        *,
        expected_data_uuid: Optional[str] = None,
        expected_rootfs_uuid: Optional[str] = None,
        storage_transaction_id: Optional[str] = None,
        preseed_fresh: bool = False,
    ) -> dict[str, Any]:
        """Converge rootfs plus the one persistent, never-silently-replaced data image."""
        self.ensure_instance_lease()
        pinned_data_uuid = expected_data_uuid
        pinned_rootfs_uuid = expected_rootfs_uuid
        if storage_transaction_id is not None and re.fullmatch(
            r"[0-9a-f]{32}",
            storage_transaction_id,
        ) is None:
            return self._storage_error(
                "storage_state_invalid",
                "storage transaction identity is invalid",
            )
        store = _pkg().StorageStateStore(self.context, self.lease)
        try:
            state = store.load()
            legacy = self._legacy_engine_record()
        except StorageError as exc:
            return exc.as_dict()
        if (
            storage_transaction_id is not None
            and isinstance(state, Mapping)
            and state.get("state") == "pending"
            and state.get("source") == "fresh"
            and state.get("transactionId") != storage_transaction_id
        ):
            return self._storage_error(
                "storage_identity_mismatch",
                "pending fresh storage uses a different journal transaction",
            )

        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        if volume == {}:
            return self._storage_error(
                "resource_conflict",
                "Docker volume inspection returned invalid identity",
            )
        if volume is not None and not self._volume_matches_lease(volume):
            return self._storage_error(
                "resource_conflict",
                "Docker volume is not owned by this instance",
            )

        if state is not None and state["state"] == "committed":
            if volume is None:
                return self._storage_error(
                    "storage_volume_missing",
                    "committed instance data volume is missing",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_volume_missing"),
                )
            image = self._inspect_volume_image(volume)
            if not image.get("ok"):
                return self._storage_error(
                    "storage_image_invalid",
                    "committed instance data image is missing or invalid",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_image_invalid"),
                    image=image,
                )
            rootfs = self._inspect_volume_image(
                volume,
                image_name=ROOTFS_IMAGE_NAME,
            )
            if rootfs.get("ok") is not True:
                return self._storage_error(
                    "storage_image_invalid",
                    "committed rootfs image is missing or invalid",
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_image_invalid",
                    ),
                    rootfs=rootfs,
                )
            if (
                pinned_rootfs_uuid is not None
                and rootfs["filesystemUuid"] != pinned_rootfs_uuid
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "rootfs differs from the convergence journal pin",
                )
            expected_rootfs_uuid = str(
                state["rootfsFilesystemUuid"] or rootfs["filesystemUuid"]
            )
            if (
                state["rootfsFilesystemUuid"]
                and rootfs["filesystemUuid"] != state["rootfsFilesystemUuid"]
                or state["observedRootfsSizeBytes"]
                and int(rootfs["logicalSizeBytes"])
                != int(state["observedRootfsSizeBytes"])
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "committed rootfs identity or geometry changed",
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_identity_mismatch",
                    ),
                    rootfs=rootfs,
                )
            if (
                pinned_data_uuid is not None
                and image["filesystemUuid"] != pinned_data_uuid
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "data image differs from the convergence journal pin",
                )
            if image["filesystemUuid"] != state["filesystemUuid"]:
                return self._storage_error(
                    "storage_identity_mismatch",
                    "committed data image UUID changed",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_identity_mismatch"),
                    image=image,
                )
            logical_size = int(image["logicalSizeBytes"])
            filesystem_size = int(image["filesystemSizeBytes"])
            if (
                logical_size > CANONICAL_DATA_SIZE_BYTES
                or filesystem_size > logical_size
            ):
                return self._storage_error(
                    "storage_size_unsafe",
                    "refusing to shrink an oversized or inconsistent data image",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_size_unsafe"),
                    image=image,
                )
            observations_migrated = int(state["hostAllocatedBytes"]) == 0
            observations_match = (
                logical_size == int(state["observedLogicalSizeBytes"])
                and filesystem_size == int(state["observedFilesystemSizeBytes"])
            )
            if not observations_match and not observations_migrated:
                return self._storage_error(
                    "storage_identity_mismatch",
                    "committed data image geometry changed outside its transaction",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_identity_mismatch"),
                    image=image,
                )
            if (
                logical_size < CANONICAL_DATA_SIZE_BYTES
                or filesystem_size < CANONICAL_DATA_SIZE_BYTES
            ):
                return self._converge_storage_growth(store, state, image)
            action = self._run_storage_image_action(
                "preserve",
                expected_uuid=str(state["filesystemUuid"]),
                transaction_id=str(state["transactionId"]),
                expected_rootfs_uuid=expected_rootfs_uuid,
            )
            if not action.get("ok"):
                code = str(action.get("error") or "storage_image_invalid")
                rootfs_failed = code == "rootfs_image_build_failed"
                return self._storage_error(
                    code,
                    str(action.get("message") or "instance image preparation failed"),
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=rootfs_failed,
                        error="" if rootfs_failed else code,
                    ),
                    imageAction=action,
                )
            if (
                action.get("filesystemUuid") != state["filesystemUuid"]
                or action.get("logicalSizeBytes") != CANONICAL_DATA_SIZE_BYTES
                or action.get("filesystemSizeBytes") != CANONICAL_DATA_SIZE_BYTES
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "persistent data image validation failed",
                    storage=_pkg().public_storage_state(state, healthy=False, error="storage_identity_mismatch"),
                    imageAction=action,
                )
            try:
                refreshed = store.refresh(state, action)
                refreshed = self._cleanup_committed_rootfs_backup(store, refreshed)
            except (StorageError, KeyError, TypeError, ValueError) as exc:
                if isinstance(exc, StorageError):
                    return exc.as_dict()
                return self._storage_error(
                    "storage_state_invalid",
                    "cannot refresh committed storage observations",
                )
            if preseed_fresh and state.get("source") == "fresh":
                self._finalize_fresh_location_preseed()
            return {
                "ok": True,
                "volume": {"ok": True, "exists": True},
                "imageAction": action,
                "storage": _pkg().public_storage_state(refreshed, healthy=True),
            }

        if (
            state is not None
            and state["state"] == "pending"
            and state["temporaryImage"] == ""
        ):
            if volume is None:
                return self._storage_error(
                    "storage_volume_missing",
                    "pending growth data volume is missing",
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_volume_missing",
                    ),
                )
            image = self._inspect_volume_image(volume)
            if (
                image.get("ok") is not True
                or image.get("filesystemUuid") != state["filesystemUuid"]
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "pending growth data image identity changed",
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_identity_mismatch",
                    ),
                    image=image,
                )
            logical_size = int(image["logicalSizeBytes"])
            filesystem_size = int(image["filesystemSizeBytes"])
            if (
                logical_size > CANONICAL_DATA_SIZE_BYTES
                or filesystem_size > logical_size
                or logical_size < int(state["observedLogicalSizeBytes"])
                or filesystem_size < int(state["observedFilesystemSizeBytes"])
            ):
                return self._storage_error(
                    "storage_size_unsafe",
                    "pending growth image was shrunk or exceeds canonical capacity",
                    storage=_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_size_unsafe",
                    ),
                    image=image,
                )
            return self._converge_storage_growth(store, state, image)

        if state is None and legacy is not None:
            legacy_volume, _ = self._inspect_docker_object("volume", legacy["volumeName"])
            if (
                legacy_volume is None
                or not legacy_volume
                or legacy_volume.get("Driver") != "local"
            ):
                return self._storage_error(
                    "storage_legacy_invalid",
                    "recorded legacy data volume is missing or not local",
                )
            attachments, attachment_status = self._volume_attachments(legacy["volumeName"])
            if attachments is None:
                return attachment_status
            unexpected = [
                {"id": container_id, "name": name}
                for container_id, name in attachments
                if not legacy["containerName"] or name != legacy["containerName"]
            ]
            if unexpected:
                return self._storage_error(
                    "storage_legacy_attached",
                    "legacy data volume has an unknown container attachment",
                    attachments=unexpected,
                )
            if attachments:
                removed = self._remove_legacy_container(
                    attachments[0][0],
                    legacy["containerName"],
                    legacy["volumeName"],
                )
                if not removed.get("ok"):
                    return self._storage_error(
                        "storage_legacy_attached",
                        "legacy data container could not be stopped safely",
                        removal=removed,
                    )
            source = self._inspect_volume_image(legacy_volume)
            if not source.get("ok"):
                return self._storage_error(
                    "storage_legacy_invalid",
                    "legacy data image is missing or invalid",
                    source=source,
                )
            if (
                int(source["logicalSizeBytes"]) > CANONICAL_DATA_SIZE_BYTES
                or int(source["filesystemSizeBytes"])
                > int(source["logicalSizeBytes"])
            ):
                return self._storage_error(
                    "storage_size_unsafe",
                    "legacy data image exceeds canonical capacity",
                    source=source,
                )
            backup_image = ""
            backup_uuid = ""
            backup_size = 0
            if volume is not None:
                target = self._inspect_volume_image(volume)
                if not target.get("ok"):
                    return self._storage_error(
                        "storage_image_invalid",
                        "tagged data volume exists without a valid data image",
                        target=target,
                    )
                if (
                    int(target["logicalSizeBytes"]) > CANONICAL_DATA_SIZE_BYTES
                    or int(target["filesystemSizeBytes"])
                    > int(target["logicalSizeBytes"])
                ):
                    return self._storage_error(
                        "storage_size_unsafe",
                        "tagged data image exceeds canonical capacity",
                        target=target,
                    )
                if target["filesystemUuid"] != source["filesystemUuid"]:
                    transaction = secrets.token_hex(16)
                    backup_image = _pkg().backup_image_name(transaction)
                    backup_uuid = target["filesystemUuid"]
                    backup_size = int(target["logicalSizeBytes"])
                    state = store.pending(
                        "legacy",
                        transaction_id=transaction,
                        legacy_volume=legacy["volumeName"],
                        legacy_filesystem_uuid=source["filesystemUuid"],
                        backup_image=backup_image,
                        backup_filesystem_uuid=backup_uuid,
                        backup_size_bytes=backup_size,
                    )
            if state is None:
                state = store.pending(
                    "legacy",
                    legacy_volume=legacy["volumeName"],
                    legacy_filesystem_uuid=source["filesystemUuid"],
                )

        if state is None:
            if volume is None:
                # A caller-pinned data UUID (convergence boot-seed journal)
                # is the fixed identity of the fresh image: the pending
                # record must carry it so initialize/commit produce exactly
                # that UUID instead of silently generating a divergent one.
                # The rootfs pin cannot join the pending record (rootfs
                # identity is all-or-nothing), so it is enforced at the
                # initialize action and the post-action check below.
                state = store.pending(
                    "fresh",
                    transaction_id=storage_transaction_id,
                    filesystem_uuid=str(pinned_data_uuid or ""),
                )
            else:
                adopted = self._inspect_volume_image(volume)
                if not adopted.get("ok"):
                    return self._storage_error(
                        "storage_uninitialized_volume",
                        "existing instance volume has no valid data image",
                        image=adopted,
                    )
                if (
                    int(adopted["logicalSizeBytes"]) > CANONICAL_DATA_SIZE_BYTES
                    or int(adopted["filesystemSizeBytes"])
                    > int(adopted["logicalSizeBytes"])
                ):
                    return self._storage_error(
                        "storage_size_unsafe",
                        "refusing to adopt an oversized or inconsistent data image",
                        image=adopted,
                    )
                state = store.pending(
                    "adopted",
                    filesystem_uuid=str(adopted["filesystemUuid"]),
                    observed_logical_size_bytes=int(adopted["logicalSizeBytes"]),
                    observed_filesystem_size_bytes=int(adopted["filesystemSizeBytes"]),
                    host_allocated_bytes=int(adopted["allocatedBytes"]),
                    growth=True,
                )
                return self._converge_storage_growth(store, state, adopted)

        if state["source"] == "legacy":
            source_volume, _ = self._inspect_docker_object(
                "volume",
                state["legacyVolume"],
            )
            if (
                source_volume is None
                or not source_volume
                or source_volume.get("Driver") != "local"
            ):
                return self._storage_error(
                    "storage_legacy_invalid",
                    "pending legacy data volume is missing or not local",
                )
            attachments, attachment_status = self._volume_attachments(
                state["legacyVolume"],
            )
            if attachments is None:
                return attachment_status
            expected_container = (
                legacy["containerName"]
                if legacy is not None
                and legacy["volumeName"] == state["legacyVolume"]
                else ""
            )
            if attachments:
                if (
                    not expected_container
                    or len(attachments) != 1
                    or attachments[0][1] != expected_container
                ):
                    return self._storage_error(
                        "storage_legacy_attached",
                        "pending legacy volume has an unknown container attachment",
                    )
                removed = self._remove_legacy_container(
                    attachments[0][0],
                    expected_container,
                    state["legacyVolume"],
                )
                if not removed.get("ok"):
                    return self._storage_error(
                        "storage_legacy_attached",
                        "pending legacy container could not be stopped safely",
                        removal=removed,
                    )
            source_image = self._inspect_volume_image(source_volume)
            if (
                not source_image.get("ok")
                or source_image.get("filesystemUuid")
                != state["legacyFilesystemUuid"]
                or int(source_image.get("logicalSizeBytes", 0))
                > CANONICAL_DATA_SIZE_BYTES
                or int(source_image.get("filesystemSizeBytes", 0))
                > int(source_image.get("logicalSizeBytes", 0))
            ):
                return self._storage_error(
                    "storage_legacy_invalid",
                    "pending legacy data image identity changed",
                    source=source_image,
                )

        if volume is None:
            created = self.ensure_volume()
            if not created.get("ok"):
                return self._storage_error(
                    "resource_conflict",
                    "instance data volume creation failed",
                    volume=created,
                )
            volume = created.get("volume")
            if not isinstance(volume, dict) or not self._volume_matches_lease(volume):
                return self._storage_error(
                    "resource_conflict",
                    "created instance data volume identity is invalid",
                )
        fresh_seed: Optional[dict[str, str]] = None
        if state["source"] == "fresh":
            if (
                pinned_data_uuid is not None
                and state["filesystemUuid"]
                and state["filesystemUuid"] != pinned_data_uuid
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "pending fresh storage differs from the convergence journal pin",
                )
            seed_kwargs: dict[str, str] = {}
            if preseed_fresh:
                try:
                    fresh_seed = self._prepare_fresh_data_seed()
                except IdentityError as exc:
                    return exc.as_dict()
                if fresh_seed:
                    seed_kwargs = {
                        "seed_boot_id": fresh_seed.get("bootId", ""),
                        "seed_statfs_fsid": fresh_seed.get("statfsFsid", ""),
                        "seed_effective_json_b64": fresh_seed.get(
                            "effectiveJsonB64", ""
                        ),
                        "seed_location_profile_b64": fresh_seed.get(
                            "locationProfileB64", ""
                        ),
                        "seed_persist_props_b64": fresh_seed.get(
                            "persistPropsB64", ""
                        ),
                        "seed_drm_id": fresh_seed.get("drmId", ""),
                    }
            action = self._run_storage_image_action(
                "initialize",
                expected_uuid=str(state["filesystemUuid"]),
                transaction_id=state["transactionId"],
                expected_rootfs_uuid=str(
                    pinned_rootfs_uuid or state["rootfsFilesystemUuid"]
                ),
                **seed_kwargs,
            )
        elif state["source"] == "adopted":
            adopted = self._inspect_volume_image(volume)
            if (
                adopted.get("ok") is not True
                or int(adopted.get("logicalSizeBytes", 0)) > CANONICAL_DATA_SIZE_BYTES
                or int(adopted.get("filesystemSizeBytes", 0))
                > int(adopted.get("logicalSizeBytes", 0))
            ):
                return self._storage_error(
                    "storage_image_invalid",
                    "pending adopted data image is invalid",
                    image=adopted,
                )
            try:
                state = store.pending(
                    "adopted",
                    transaction_id=str(state["transactionId"]),
                    filesystem_uuid=str(adopted["filesystemUuid"]),
                    observed_logical_size_bytes=int(adopted["logicalSizeBytes"]),
                    observed_filesystem_size_bytes=int(adopted["filesystemSizeBytes"]),
                    host_allocated_bytes=int(adopted["allocatedBytes"]),
                    growth=True,
                )
            except (StorageError, KeyError, TypeError, ValueError) as exc:
                if isinstance(exc, StorageError):
                    return exc.as_dict()
                return self._storage_error(
                    "storage_state_invalid",
                    "cannot resume adopted storage transaction",
                )
            return self._converge_storage_growth(store, state, adopted)
        else:
            action = self._run_storage_image_action(
                "migrate",
                expected_uuid=state["legacyFilesystemUuid"],
                transaction_id=state["transactionId"],
                legacy_volume=state["legacyVolume"],
                backup_image=state["backupImage"],
                backup_uuid=state["backupFilesystemUuid"],
                expected_rootfs_uuid=str(state["rootfsFilesystemUuid"]),
            )
        if not action.get("ok"):
            code = str(action.get("error") or "storage_image_invalid")
            return self._storage_error(
                code,
                str(action.get("message") or "instance image preparation failed"),
                storage=_pkg().public_storage_state(state, healthy=False, error=code),
                imageAction=action,
            )
        if (
            action.get("logicalSizeBytes") != CANONICAL_DATA_SIZE_BYTES
            or action.get("filesystemSizeBytes") != CANONICAL_DATA_SIZE_BYTES
        ):
            return self._storage_error(
                "storage_identity_mismatch",
                "instance data image geometry changed during transaction",
                storage=_pkg().public_storage_state(state, healthy=False, error="storage_identity_mismatch"),
                imageAction=action,
            )
        if state["source"] == "legacy" and action.get("filesystemUuid") != state["legacyFilesystemUuid"]:
            return self._storage_error(
                "storage_identity_mismatch",
                "legacy data image UUID changed during migration",
                imageAction=action,
            )
        if (
            state["source"] == "fresh"
            and pinned_rootfs_uuid is not None
            and str(action.get("rootfsFilesystemUuid") or "").lower()
            != pinned_rootfs_uuid.lower()
        ):
            return self._storage_error(
                "storage_identity_mismatch",
                "fresh rootfs image UUID differs from the convergence journal pin",
                imageAction=action,
            )
        try:
            committed = store.commit(state, action)
            committed = self._cleanup_committed_rootfs_backup(store, committed)
        except (StorageError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StorageError):
                return exc.as_dict()
            return self._storage_error(
                "storage_state_invalid",
                "cannot commit instance storage transaction",
            )
        if preseed_fresh and fresh_seed and fresh_seed.get("locationProfileB64"):
            self._finalize_fresh_location_preseed()
        return {
            "ok": True,
            "volume": {"ok": True, "exists": True},
            "imageAction": action,
            "storage": _pkg().public_storage_state(committed, healthy=True),
            **(
                {"bootSeedPrestaged": True}
                if preseed_fresh and fresh_seed
                else {}
            ),
        }

    @staticmethod
    def _committed_storage_uuids(
        state: Optional[Mapping[str, Any]],
    ) -> tuple[Optional[str], Optional[str]]:
        if not isinstance(state, Mapping) or state.get("state") != "committed":
            return None, None
        data_uuid = state.get("filesystemUuid")
        rootfs_uuid = state.get("rootfsFilesystemUuid")
        return (
            str(data_uuid) if isinstance(data_uuid, str) else None,
            str(rootfs_uuid) if isinstance(rootfs_uuid, str) else None,
        )

    def converge_storage(
        self,
        boot_seed_target: Optional[Mapping[str, Any]] = None,
        regeneration_capability: Any = None,
        expected_data_uuid: Optional[str] = None,
        expected_rootfs_uuid: Optional[str] = None,
        storage_transaction_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Converge storage once, validating any executor-pinned UUID targets."""
        if regeneration_capability is not None and not isinstance(
            regeneration_capability,
            Mapping,
        ):
            return self._storage_error(
                "device_regeneration_state_invalid",
                "regeneration capability is invalid",
            )
        if isinstance(boot_seed_target, Mapping):
            expected_data_uuid = str(
                boot_seed_target.get("dataUuid") or expected_data_uuid or ""
            ) or None
            expected_rootfs_uuid = str(
                boot_seed_target.get("rootfsUuid")
                or expected_rootfs_uuid
                or ""
            ) or None
            storage_transaction_id = str(
                boot_seed_target.get("transactionId")
                or storage_transaction_id
                or ""
            ) or None
        result = self.ensure_instance_storage(
            expected_data_uuid=expected_data_uuid,
            expected_rootfs_uuid=expected_rootfs_uuid,
            storage_transaction_id=storage_transaction_id,
            preseed_fresh=boot_seed_target is None,
        )
        if result.get("ok") is not True:
            return result
        try:
            state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError as exc:
            return exc.as_dict()
        data_uuid, rootfs_uuid = self._committed_storage_uuids(state)
        if expected_data_uuid is not None or expected_rootfs_uuid is not None:
            expected_data = expected_data_uuid
            expected_rootfs = expected_rootfs_uuid
            if (
                expected_data is not None
                and expected_data != data_uuid
                or expected_rootfs is not None
                and expected_rootfs != rootfs_uuid
            ):
                return self._storage_error(
                    "storage_identity_mismatch",
                    "committed storage differs from the fixed convergence target",
                )
        return {
            **result,
            "dataUuid": data_uuid,
            "rootfsUuid": rootfs_uuid,
        }

    def data_sentinel(self, *, create: bool = False) -> dict[str, Any]:
        try:
            state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError as exc:

            return exc.as_dict()
        if state is None or state.get("state") != "committed":
            return self._storage_error(
                "storage_not_initialized",
                "instance storage is not committed",
            )
        expected = f"{self.context.instance_id} {state['filesystemUuid']}"
        directory = "/data/local/tmp/runtime-state"
        path = f"{directory}/storage-sentinel.v1"
        quoted_expected = shlex.quote(expected)
        expected_digest = hashlib.sha256(f"{expected}\n".encode("ascii")).hexdigest()
        command = (
            "set -eu; "
            f"d={shlex.quote(directory)}; f={shlex.quote(path)}; "
            + (
                "if [ ! -e ${f} ]; then "
                "umask 077; mkdir -p ${d}; chown 0:0 ${d}; chmod 700 ${d}; "
                f"echo {quoted_expected} > ${{d}}/.storage-sentinel.new; "
                "chown 0:0 ${d}/.storage-sentinel.new; "
                "chmod 600 ${d}/.storage-sentinel.new; "
                "sync; "
                "mv -f ${d}/.storage-sentinel.new ${f}; sync; fi; "
                if create
                else ""
            )
            + "[ -d ${d} ] && [ ! -L ${d} ]; "
            "[ $(stat -c %u:%g:%a ${d}) = 0:0:700 ]; "
            "[ -f ${f} ] && [ ! -L ${f} ]; "
            "actual=$(sha256sum ${f}); actual=${actual%% *}; "
            f"[ ${{actual}} = {expected_digest} ]; "
            "[ $(stat -c %u:%g:%a ${f}) = 0:0:600 ]"
        )
        try:
            result = self.daemon_client(timeout=10.0).root_exec(command)
        except Exception:
            return self._storage_error(
                "storage_sentinel_unavailable",
                "live data sentinel is unavailable",
            )
        if not isinstance(result, dict) or result.get("ok") is not True:
            code = (
                result.get("errorCode") or result.get("error")
                if isinstance(result, Mapping)
                else None
            )
            if code != "rootd_command_failed":
                return self._storage_error(
                    "storage_sentinel_unavailable",
                    "live data sentinel is unavailable",
                )
            return self._storage_error(
                "storage_sentinel_mismatch",
                "live data sentinel does not match this instance",
            )
        return {
            "ok": True,
            "path": path,
            "instanceId": self.context.short_id,
            "filesystemUuid": state["filesystemUuid"],
            "createdIfMissing": create,
        }

    def device_identity_status(self) -> dict[str, Any]:
        try:
            state = _pkg().DeviceIdentityStore(self.context).load()
        except IdentityError as exc:
            return exc.as_dict()
        if state is None:
            return {"ok": False, "initialized": False}
        return {"ok": True, **_pkg().public_identity_state(state)}

    def _inspect_volume_storage_batched(
        self,
        volume: Mapping[str, Any],
    ) -> Optional[tuple[dict[str, Any], dict[str, Any], str]]:
        mountpoint = volume.get("Mountpoint")
        if (
            not isinstance(mountpoint, str)
            or not mountpoint.startswith("/")
            or "\n" in mountpoint
        ):
            return None
        base = mountpoint.rstrip("/")
        data_path = shlex.quote(f"{base}/{DATA_IMAGE_NAME}")
        rootfs_path = shlex.quote(f"{base}/{ROOTFS_IMAGE_NAME}")
        marker_path = shlex.quote(f"{base}/xenoid-rootfs.img.source.sha256")
        script = (
            "inspect_img() { "
            "p=$1; "
            "if [ ! -f \"$p\" ] || [ -L \"$p\" ] || [ ! -s \"$p\" ]; then printf 'ERR=1\\n'; return 0; fi; "
            "if [ \"$(blkid -p -s TYPE -o value -- \"$p\" 2>/dev/null)\" != ext4 ]; then printf 'ERR=1\\n'; return 0; fi; "
            "set -- $(tune2fs -l \"$p\" 2>/dev/null | awk -F: "
            "'/Block count:/ {gsub(/[[:space:]]/,\"\",$2); c=$2} "
            "/Block size:/ {gsub(/[[:space:]]/,\"\",$2); s=$2} END {print c,s}'); "
            "if [ \"$#\" -ne 2 ] || [ \"$1\" -le 0 ] || [ \"$2\" -le 0 ]; then printf 'ERR=1\\n'; return 0; fi; "
            "fs_bytes=$(($1 * $2)); "
            "set -- $(df -B1 --output=size,avail \"$p\" | awk 'NR==2 {print $1,$2}'); "
            "if [ \"$#\" -ne 2 ] || [ \"$1\" -le 0 ] || [ \"$2\" -lt 0 ]; then printf 'ERR=1\\n'; return 0; fi; "
            "printf 'XENOID_DATA_UUID=%s\\n' \"$(blkid -p -s UUID -o value -- \"$p\" | tr A-F a-f)\"; "
            "printf 'XENOID_DATA_LOGICAL_SIZE=%s\\n' \"$(stat -c %s -- \"$p\")\"; "
            "printf 'XENOID_DATA_FILESYSTEM_SIZE=%s\\n' \"$fs_bytes\"; "
            "printf 'XENOID_DATA_ALLOCATED_SIZE=%s\\n' \"$(( $(stat -c %b -- \"$p\") * 512 ))\"; "
            "printf 'XENOID_DATA_BACKING_TOTAL=%s\\n' \"$1\"; "
            "printf 'XENOID_DATA_BACKING_AVAILABLE=%s\\n' \"$2\"; "
            "}; "
            f"printf '===DATA===\\n'; inspect_img {data_path}; "
            f"printf '===ROOTFS===\\n'; inspect_img {rootfs_path}; "
            f"printf '===MARKER===\\n'; cat {marker_path} 2>/dev/null || true"
        )
        proc = self._engine_host_shell(script)
        if proc.returncode != 0:
            return None
        out = str(proc.stdout or "")
        if "===DATA===\n" not in out or "===ROOTFS===\n" not in out or "===MARKER===\n" not in out:
            return None
        after_data = out.split("===DATA===\n", 1)[1]
        data_block, rest = after_data.split("===ROOTFS===\n", 1)
        rootfs_block, marker_block = rest.split("===MARKER===\n", 1)

        def parse_block(block: str, image_name: str) -> dict[str, Any]:
            if "ERR=1" in block:
                return {
                    "ok": False,
                    "error": "storage_image_invalid",
                    "message": "persistent data image is missing or invalid",
                    "returncode": 1,
                }
            try:
                geometry = _pkg().parse_storage_result(block)
            except StorageError as exc:
                return exc.as_dict()
            warning_threshold = max(
                5 * 1024 * 1024 * 1024,
                geometry["backingTotalBytes"] // 10,
            )
            pressure = geometry["backingAvailableBytes"] <= warning_threshold
            return {
                "ok": True,
                **geometry,
                "image": image_name,
                "backingPressure": pressure,
                **(
                    {
                        "warning": (
                            "Docker backing storage is low; free host or VM disk space "
                            "before write-heavy Android workloads"
                        )
                    }
                    if pressure
                    else {}
                ),
            }

        return (
            parse_block(data_block, DATA_IMAGE_NAME),
            parse_block(rootfs_block, ROOTFS_IMAGE_NAME),
            marker_block.strip(),
        )

    def storage_status(self) -> dict[str, Any]:
        store = _pkg().StorageStateStore(self.context, self.lease)
        try:
            state = store.load()
        except StorageError as exc:
            return exc.as_dict()
        if state is None:
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                **_pkg().public_storage_state(
                    None,
                    healthy=False,
                    error="storage_not_initialized",
                ),
            }
        if state["state"] != "committed":
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="storage_transaction_pending",
                ),
            }
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        if volume is None:
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="storage_volume_missing",
                ),
            }
        if not volume or not self._volume_matches_lease(volume):
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="resource_conflict",
                ),
            }
        batched_storage: Optional[tuple[dict[str, Any], dict[str, Any], str]] = None
        if (
            type(self)._inspect_volume_image is _pkg().RuntimeManager._inspect_volume_image
            and "_inspect_volume_image" not in self.__dict__
            and "_engine_host_shell" not in self.__dict__
            and type(self)._engine_host_shell is _pkg().RuntimeManager._engine_host_shell
        ):
            batched_storage = self._inspect_volume_storage_batched(volume)
        if batched_storage is not None:
            image, rootfs, rootfs_source = batched_storage
        else:
            image = self._inspect_volume_image(volume)
        if (
            not image.get("ok")
            or image.get("filesystemUuid") != state["filesystemUuid"]
            or int(image.get("logicalSizeBytes", 0)) > CANONICAL_DATA_SIZE_BYTES
            or int(image.get("filesystemSizeBytes", 0))
            > int(image.get("logicalSizeBytes", 0))
        ):
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                "image": image,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="storage_identity_mismatch",
                ),
            }
        if (
            image.get("logicalSizeBytes") != CANONICAL_DATA_SIZE_BYTES
            or image.get("filesystemSizeBytes") != CANONICAL_DATA_SIZE_BYTES
        ):
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                "image": image,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="storage_growth_required",
                ),
            }
        if batched_storage is None:
            rootfs = self._inspect_volume_image(
                volume,
                image_name=ROOTFS_IMAGE_NAME,
            )
            mountpoint = volume.get("Mountpoint")
            marker = (
                self._engine_host_shell(
                    "cat "
                    + shlex.quote(
                        f"{str(mountpoint).rstrip('/')}/xenoid-rootfs.img.source.sha256"
                    )
                )
                if isinstance(mountpoint, str)
                else None
            )
            rootfs_source = (
                str(marker.stdout or "").strip()
                if marker is not None and marker.returncode == 0
                else ""
            )
        migration_required = not bool(state.get("rootfsImage"))
        if (
            rootfs.get("ok") is not True
            or not migration_required
            and (
                rootfs.get("filesystemUuid") != state["rootfsFilesystemUuid"]
                or rootfs.get("logicalSizeBytes")
                != state["observedRootfsSizeBytes"]
                or rootfs_source != state["rootfsSourceSha256"]
            )
        ):
            return {
                "ok": False,
                "volume": self.lease.volume_name,
                "image": image,
                "rootfsImage": rootfs,
                **_pkg().public_storage_state(
                    state,
                    healthy=False,
                    error="storage_identity_mismatch",
                ),
            }
        backup_status: Optional[dict[str, Any]] = None
        if state["backupImage"]:
            backup_status = self._inspect_volume_image(volume, state["backupImage"])
            if (
                not backup_status.get("ok")
                or backup_status.get("filesystemUuid")
                != state["backupFilesystemUuid"]
                or backup_status.get("logicalSizeBytes") != state["backupSizeBytes"]
            ):
                return {
                    "ok": False,
                    "volume": self.lease.volume_name,
                    "image": image,
                    "backupImage": backup_status,
                    **_pkg().public_storage_state(
                        state,
                        healthy=False,
                        error="storage_backup_mismatch",
                    ),
                }
        return {
            "ok": True,
            "volume": self.lease.volume_name,
            "image": image,
            "backupImage": backup_status,
            "rootfsImage": rootfs,
            "migrationRequired": migration_required,
            **_pkg().public_storage_state(state, healthy=True),
            **(
                {"warning": image["warning"]}
                if isinstance(image.get("warning"), str)
                else {}
            ),
        }

    def snapshot_create(self, name: str, description: str = "") -> dict[str, Any]:
        from ..snapshots import SnapshotStore
        return SnapshotStore(self).create(name, description=description)

    def snapshot_list(self) -> dict[str, Any]:
        from ..snapshots import SnapshotStore
        return SnapshotStore(self).list()

    def snapshot_restore(self, name: str) -> dict[str, Any]:
        from ..snapshots import SnapshotStore
        return SnapshotStore(self).restore(name)

    def snapshot_delete(self, name: str) -> dict[str, Any]:
        from ..snapshots import SnapshotStore
        return SnapshotStore(self).delete(name)
