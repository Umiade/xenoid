# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import concurrent.futures
import hashlib
import json
import re
import shlex
import stat
from typing import Any, Mapping, Optional

from ..artifacts import (
    ArtifactOutput,
    ArtifactRecord,
    ArtifactSnapshot,
    TARGETS,
)
from ..config import InstanceError, validate_image_reference
from ..device_identity import IdentityError
from ..google_services import GoogleServicesError, PROVIDER_NONE
from ..storage import DATA_IMAGE_NAME, StorageError

from ._constants import (
    _CONVERGENCE_ACCEPTANCE_CHECKS,
    _CONVERGENCE_ARTIFACT_TARGETS,
    _CONVERGENCE_REMOTE_ARTIFACTS,
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _SHA256_PATTERN,
    _pkg,
    _runtime_archetype,
)


class ObserveMixin:
    def _observe_artifact_records(
        self,
    ) -> tuple[list[str], list[dict[str, Any]], Optional[ArtifactSnapshot]]:
        builder = _pkg().ArtifactBuilder(
            self.context.project_root,
            environment=self.docker_env(),
            read_only=True,
        )
        builder._deadline = _pkg().time.monotonic() + 60.0
        builder._load_digest_store()
        unique_tools = sorted(
            {
                tool
                for name in _CONVERGENCE_ARTIFACT_TARGETS
                for tool in TARGETS[name].tools
            }
        )
        if len(unique_tools) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(builder._tool_identity, tool) for tool in unique_tools]
                for future in futures:
                    try:
                        future.result()
                    except Exception:
                        pass
        records: list[ArtifactRecord] = []
        stale: list[str] = []
        public: list[dict[str, Any]] = []
        for name in _CONVERGENCE_ARTIFACT_TARGETS:
            target = TARGETS[name]
            record_path = builder._record_root / f"{name}.json"
            try:
                info = record_path.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != _pkg().os.getuid()
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size > 1024 * 1024
                ):
                    raise OSError
                raw = json.loads(record_path.read_text(encoding="ascii"))
                if set(raw) != {
                    "schema",
                    "target",
                    "inputSha256",
                    "toolSha256",
                    "outputs",
                    "completedAt",
                } or raw.get("target") != name:
                    raise ValueError
                input_sha, tool_sha = builder._identity(target)
                if (
                    raw.get("schema") != "dev.xenoid.artifact/v1"
                    or raw.get("inputSha256") != input_sha
                    or raw.get("toolSha256") != tool_sha
                    or not isinstance(raw.get("outputs"), list)
                ):
                    raise ValueError
                outputs: list[ArtifactOutput] = []
                sanitized_outputs: list[dict[str, Any]] = []
                for output in raw["outputs"]:
                    if not isinstance(output, Mapping):
                        raise ValueError
                    digest = output.get("sha256")
                    size = output.get("size")
                    mode_value = output.get("mode")
                    if (
                        not isinstance(digest, str)
                        or _SHA256_PATTERN.fullmatch(digest) is None
                        or not isinstance(size, int)
                        or isinstance(size, bool)
                        or not isinstance(mode_value, str)
                        or re.fullmatch(r"0[0-7]{3}", mode_value) is None
                    ):
                        raise ValueError
                    object_path = builder._object_root / digest
                    object_info = object_path.lstat()
                    if (
                        not stat.S_ISREG(object_info.st_mode)
                        or stat.S_ISLNK(object_info.st_mode)
                        or object_info.st_uid != _pkg().os.getuid()
                        or object_info.st_nlink != 1
                        or stat.S_IMODE(object_info.st_mode) != 0o600
                        or object_info.st_size != size
                        or builder._cached_file_digest(object_path) != digest
                    ):
                        raise OSError
                    artifact_output = ArtifactOutput(
                        str(output["path"]),
                        int(mode_value, 8),
                        size,
                        digest,
                    )
                    outputs.append(artifact_output)
                    sanitized_outputs.append(artifact_output.as_dict())
                record = ArtifactRecord(
                    name,
                    input_sha,
                    tool_sha,
                    tuple(outputs),
                    str(raw["completedAt"]),
                )
                records.append(record)
                public.append(
                    {
                        "schema": "dev.xenoid.artifact/v1",
                        "target": name,
                        "inputSha256": input_sha,
                        "toolSha256": tool_sha,
                        "outputs": sanitized_outputs,
                    }
                )
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                stale.append(name)
        if builder._lock_root.is_dir():
            builder._save_digest_store()
        self._last_artifact_builder = builder
        snapshot = (
            ArtifactSnapshot(
                tuple(record.target for record in records),
                tuple(records),
                hashlib.sha256(
                    json.dumps(
                        [
                            {
                                "target": record.target,
                                "inputSha256": record.input_sha256,
                                "toolSha256": record.tool_sha256,
                                "outputs": [
                                    output.as_dict()
                                    for output in record.outputs
                                ],
                            }
                            for record in records
                        ],
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("ascii")
                ).hexdigest(),
            )
            if not stale
            else None
        )
        return stale, public, snapshot

    def _observe_desired_runtime_image(
        self,
        snapshot: Optional[ArtifactSnapshot],
        *,
        selected_input_sha256: Optional[str] = None,
    ) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]], Optional[str]]:
        if snapshot is None:
            return None, None, "artifact_record_unavailable"

        builder = _pkg().RuntimeImageBuilder(
            self.context.project_root,
            self.docker_base_cmd(),
            self.docker_env(),
            artifact_builder=(
                self._last_artifact_builder
                if self._last_artifact_builder is not None
                else _pkg().ArtifactBuilder(
                    self.context.project_root,
                    environment=self.docker_env(),
                    read_only=True,
                )
            ),
            runner=self._run_runtime_image_command,
            engine_lock=self._runtime_image_engine_lock,
            archetype=_runtime_archetype(self).archetype_id,
            read_only=True,
        )
        try:
            spec = self.google_runtime_spec(
                "convergence-observe",
                require_assets=False,
            )
            desired = builder.input_record(
                validate_image_reference(self.base_image_for_build()),
                configured_tag=validate_image_reference(
                    self.cfg.runtime_image_tag,
                    require_tag=True,
                    allow_digest=False,
                ),
                google_spec=spec,
            )
            selected = builder.lookup(
                selected_input_sha256 or str(desired["inputSha256"])
            )
            if selected is not None:
                image, inspected = self._inspect_docker_object(
                    "image",
                    str(selected["derivedTag"]),
                )
                if (
                    inspected.returncode != 0
                    or not isinstance(image, Mapping)
                    or image.get("Id") != selected.get("imageId")
                ):
                    selected = None
            return desired, selected, None
        except Exception as exc:
            return (
                None,
                None,
                str(getattr(exc, "code", "runtime_image_input_unavailable")),
            )

    def _observe_pending_operations(self) -> dict[str, Any]:
        from ..convergence import ConvergenceError, ConvergenceJournal

        result: dict[str, Any] = {
            "convergence": None,
            "regeneration": None,
        }
        for key, path in (
            ("convergence", self.context.state_root / "convergence-v1.json"),
            ("regeneration", _pkg().RegenerationJournal(self.context).path),
        ):
            try:
                info = path.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != _pkg().os.getuid()
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size > 256 * 1024
                ):
                    raise OSError
                if key == "regeneration":
                    raw = _pkg().RegenerationJournal(self.context).load()
                else:
                    raw = ConvergenceJournal(
                        self.context.state_root,
                        instance_id=self.context.instance_id,
                    ).load()
                if not isinstance(raw, Mapping):
                    raise ValueError("pending journal disappeared")
                result[key] = {
                    "schema": raw.get("schema"),
                    "phase": raw.get("phase"),
                    "operationId": raw.get("operationId")
                    or raw.get("transactionId"),
                }
            except FileNotFoundError:
                pass
            except (OSError, UnicodeError, ValueError, IdentityError, ConvergenceError):
                result[key] = {"error": f"{key}_journal_invalid"}
        if result["regeneration"] is None:
            try:
                regeneration = _pkg().RegenerationJournal(self.context).load()
            except IdentityError as exc:
                if exc.code == "device_regeneration_legacy_pending":
                    result["regeneration"] = {
                        "schema": None,
                        "phase": "legacy_pending",
                        "operationId": None,
                    }
                else:
                    result["regeneration"] = {
                        "error": "regeneration_journal_invalid"
                    }
            else:
                if regeneration is not None:
                    result["regeneration"] = {
                        "schema": regeneration.get("schema"),
                        "phase": regeneration.get("phase"),
                        "operationId": regeneration.get("operationId")
                        or regeneration.get("transactionId"),
                    }
        return result

    def observe_convergence_inputs(self) -> dict[str, Any]:
        """Return only immutable source/artifact/image input identities."""
        self.ensure_instance_lease()
        artifact_targets, artifact_records, artifact_snapshot = (
            self._observe_artifact_records()
        )
        desired_image, _selected_image, _image_error = (
            self._observe_desired_runtime_image(artifact_snapshot)
        )
        return {
            "artifactTargets": artifact_targets,
            "artifactRecords": artifact_records,
            "desiredImageInputSha256": (
                desired_image.get("inputSha256")
                if isinstance(desired_image, Mapping)
                else None
            ),
            "desiredImageBootInputSha256": (
                desired_image.get("bootInputSha256")
                if isinstance(desired_image, Mapping)
                else None
            ),
        }

    def observe_runtime_envelope(self) -> dict[str, Any]:
        """Cheap inter-phase check of owned container record and StorageStateStore only."""
        self.ensure_instance_lease()
        storage_error: Optional[str] = None
        try:
            storage_state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError as exc:
            storage_state = None
            storage_error = exc.code
        data_uuid, rootfs_uuid = self._committed_storage_uuids(storage_state)
        container, container_error = self._owned_container_record()
        ownership_valid = (
            container is not None
            or container_error == "instance container does not exist"
        )
        state = "absent"
        container_id: Optional[str] = None
        started_at: Optional[str] = None
        integration_valid = True
        if container is not None:
            container_id = str(container.get("Id") or "") or None
            runtime_state = container.get("State")
            state = (
                "running"
                if isinstance(runtime_state, Mapping)
                and runtime_state.get("Running") is True
                else "stopped"
            )
            if isinstance(runtime_state, Mapping):
                started_at = str(runtime_state.get("StartedAt") or "") or None
            config = container.get("Config")
            labels = config.get("Labels") if isinstance(config, Mapping) else None
            integration_valid = self._managed_container_labels_match(labels)
        elif container_error != "instance container does not exist":
            ownership_valid = False
            integration_valid = False
        storage_valid = storage_error is None and (
            (
                isinstance(storage_state, Mapping)
                and storage_state.get("state") == "committed"
            )
            or (storage_state is None and state == "absent")
        )
        return {
            "schema": "dev.xenoid.runtime-envelope/v1",
            "instanceId": self.context.instance_id,
            "state": state,
            "containerId": container_id,
            "startedAt": started_at,
            "ownershipValid": ownership_valid,
            "integrationIdentityValid": integration_valid,
            "storageValid": storage_valid,
            "dataUuid": data_uuid,
            "rootfsUuid": rootfs_uuid,
            "storageState": (
                str(storage_state.get("state"))
                if isinstance(storage_state, Mapping)
                and isinstance(storage_state.get("state"), str)
                else None
            ),
            "storageError": storage_error,
        }

    def _instance_generated_frida_scripts(self) -> list[Path]:
        """List only instance-owned generated-*.js Frida scripts (never custom scripts)."""
        candidates: list[Path] = []
        seen_dirs: set[Path] = set()
        for base in (self.context.state_root, self.context.config_path.parent):
            frida_dir = base / "frida"
            try:
                dir_info = frida_dir.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise InstanceError("inspection_host_cleanup_failed", "generated script directory is unreadable") from exc
            if not stat.S_ISDIR(dir_info.st_mode) or stat.S_ISLNK(dir_info.st_mode):
                continue
            resolved_dir = frida_dir.resolve()
            if resolved_dir in seen_dirs:
                continue
            seen_dirs.add(resolved_dir)
            try:
                entries = sorted(frida_dir.iterdir(), key=lambda item: item.name)
            except OSError as exc:
                raise InstanceError("inspection_host_cleanup_failed", "generated script directory is unreadable") from exc
            for entry in entries:
                if (
                    not entry.name.startswith("generated-")
                    or not entry.name.endswith(".js")
                ):
                    continue
                try:
                    info = entry.lstat()
                except OSError as exc:
                    raise InstanceError("inspection_host_cleanup_failed", "generated script state is unreadable") from exc
                if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == _pkg().os.getuid():
                    candidates.append(entry)
        return candidates

    def _cleanup_host_generated_frida_scripts(self) -> dict[str, Any]:
        removed = 0
        for path in self._instance_generated_frida_scripts():
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != _pkg().os.getuid():
                    continue
                path.unlink()
                removed += 1
            except FileNotFoundError:
                continue
            except OSError:
                return {
                    "ok": False,
                    "error": "inspection_host_cleanup_failed",
                    "removedCount": removed,
                }
        return {"ok": True, "removedCount": removed}

    def observe_convergence(self, skip_build: bool = False) -> dict[str, Any]:
        """Return the single read-only snapshot consumed by the planner."""
        with self._observation_cache():
            return self._observe_convergence_cached(skip_build=skip_build)

    def _observe_convergence_cached(self, skip_build: bool = False) -> dict[str, Any]:
        self.ensure_instance_lease()
        artifact_targets, artifact_records, artifact_snapshot = (
            self._observe_artifact_records()
        )
        storage = self.storage_status()
        try:
            storage_state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError:
            storage_state = None
        data_uuid, rootfs_uuid = self._committed_storage_uuids(storage_state)
        if data_uuid is None and isinstance(storage.get("filesystemUuid"), str):
            data_uuid = str(storage["filesystemUuid"])
        observed_rootfs = storage.get("rootfsImage")
        if (
            rootfs_uuid is None
            and isinstance(observed_rootfs, Mapping)
            and isinstance(observed_rootfs.get("filesystemUuid"), str)
        ):
            rootfs_uuid = str(observed_rootfs["filesystemUuid"])
        container, container_error = self._owned_container_record()
        ownership_valid = (
            container is not None
            or container_error == "instance container does not exist"
        )
        state = "absent"
        container_id: Optional[str] = None
        image_id: Optional[str] = None
        image_input: Optional[str] = None
        image_boot: Optional[str] = None
        create_spec: Optional[bool] = None
        integration_valid = True
        started_at: Optional[str] = None
        if container is not None:
            container_id = str(container.get("Id") or "") or None
            image_id = str(container.get("Image") or "") or None
            runtime_state = container.get("State")
            state = (
                "running"
                if isinstance(runtime_state, Mapping)
                and runtime_state.get("Running") is True
                else "stopped"
            )
            if isinstance(runtime_state, Mapping):
                started_at = str(runtime_state.get("StartedAt") or "") or None
            create_spec = self._container_matches_lease(
                container,
                image_identity={"ok": True},
            )
            config = container.get("Config")
            labels = config.get("Labels") if isinstance(config, Mapping) else None
            integration_valid = self._managed_container_labels_match(labels)
            current_image, _ = self._inspect_docker_object(
                "image",
                str(container.get("Image") or ""),
            )
            current_config = (
                current_image.get("Config")
                if isinstance(current_image, Mapping)
                else None
            )
            current_labels = (
                current_config.get("Labels")
                if isinstance(current_config, Mapping)
                else None
            )
            if isinstance(current_labels, Mapping):
                value = current_labels.get(_RUNTIME_INPUT_LABEL)
                image_input = value if isinstance(value, str) else None
                value = current_labels.get(_RUNTIME_BOOT_INPUT_LABEL)
                image_boot = value if isinstance(value, str) else None
        elif container_error != "instance container does not exist":
            ownership_valid = False
            integration_valid = False
        desired_image, selected_image, image_error = (
            self._observe_desired_runtime_image(
                artifact_snapshot,
                selected_input_sha256=image_input,
            )
        )
        network, _ = self._inspect_docker_object(
            "network",
            self.lease.network_name,
        )
        volume, _ = self._inspect_docker_object(
            "volume",
            self.lease.volume_name,
        )
        network_matches = (
            None if network is None else bool(network and self._network_matches_lease(network))
        )
        volume_matches = (
            None if volume is None else bool(volume and self._volume_matches_lease(volume))
        )
        identity = self.device_identity_status()
        identity_state = (
            "unknown"
            if identity.get("initialized") is not True
            else "pending"
            if identity.get("phase") not in {None, "applied"}
            else "drift"
            if (
                container_id is not None
                and identity.get("containerEpoch") != _pkg().container_epoch(container_id)
            )
            else "matching"
        )
        try:
            from ..location import (
                LocationStateStore,
                location_runtime_epoch,
                public_summary,
            )

            store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
            loc_loaded = store.load()
            if loc_loaded is None:
                location_host = {"state": "absent"}
                location_state = "unknown"
            else:
                location_host = public_summary(loc_loaded)
                desired_c = str(loc_loaded.get("desiredCountry") or "")
                desired_entry = (loc_loaded.get("profiles") or {}).get(desired_c)
                profile_dns = (
                    (desired_entry.get("profile") or {}).get("dataCall", {}).get("dnses")
                    if isinstance(desired_entry, Mapping)
                    else None
                )
                dns_drift = (
                    isinstance(desired_entry, Mapping)
                    and profile_dns != list(self.cfg.network_dns_servers)
                )
                location_state = (
                    "pending"
                    if isinstance(location_host.get("pending"), Mapping) or dns_drift
                    else "matching"
                    if location_host.get("state") == "active"
                    else "unknown"
                )
        except Exception:
            location_host = {"state": "invalid"}
            location_state = "incompatible"
        preobserved_image: Optional[Mapping[str, Any]] = None
        if isinstance(selected_image, Mapping) and selected_image.get("derivedTag") and selected_image.get("imageId"):
            preobserved_image = selected_image
        def _observe_google() -> dict[str, Any]:
            if (
                type(self).google_services_status is _pkg().RuntimeManager.google_services_status
                and "google_services_status" not in self.__dict__
            ):
                return self.google_services_status(
                    require_runtime=False,
                    _preobserved_runtime_image=preobserved_image,
                )
            return self.google_services_status(require_runtime=False)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_google = pool.submit(_observe_google)
            f_protection = pool.submit(self.observe_shared_protection)
            google = f_google.result()
            protection = f_protection.result()
        protection_error = protection.get("error")
        protection_state = (
            "matching"
            if protection.get("ok") is True
            else "incompatible"
            if protection_error
            in {
                "shared_protection_engine_unavailable",
                "shared_protection_ownership_ambiguous",
                "shared_protection_status_failed",
            }
            else "maintenance"
            if protection.get("maintenanceRequired") is True
            else "drift"
        )
        daemon_component: dict[str, Any] = {"state": "unknown"}
        deploy_components: dict[str, Any] = {
            name: {"state": "unknown"}
            for name in _CONVERGENCE_REMOTE_ARTIFACTS
        }
        bootstrap: Optional[dict[str, Any]] = None
        proxy_engine: Optional[dict[str, Any]] = None
        proxy_desired: Optional[dict[str, Any]] = None
        location_runtime_status: Optional[dict[str, Any]] = None
        adb_observation: dict[str, Any] = {"ok": False, "skipped": True}
        boot_observation: dict[str, Any] = {"ok": False, "skipped": True}
        sentinel: dict[str, Any] = {"ok": False, "skipped": True}
        if state == "running":
            adb_observation = (
                self.adb(["get-state"])
                if _pkg().which("adb") is not None
                else {"ok": False, "error": "adb not found"}
            )
            batched_guest: Optional[tuple[dict[str, Any], dict[str, dict[str, Any]]]] = None
            if (
                type(self)._remote_file_identity is _pkg().RuntimeManager._remote_file_identity
                and "_remote_file_identity" not in self.__dict__
            ):
                batched_guest = self._observe_guest_boot_and_remote_files()
            if batched_guest is not None:
                boot_observation, remote_identities = batched_guest
            else:
                boot_observation = self.docker_exec(
                    ["getprop", "sys.boot_completed"],
                    timeout=10,
                )
                remote_identities = None
            desired_daemon = next(
                (
                    output["sha256"]
                    for record in artifact_records
                    if record.get("target") == "daemon"
                    for output in record.get("outputs", [])
                ),
                None,
            )
            installed_daemon = self._installed_daemon_apk_identity()
            daemon_component = {
                "state": (
                    "matching"
                    if desired_daemon is not None
                    and installed_daemon.get("sha256") == desired_daemon
                    else "drift"
                    if installed_daemon.get("state") in {"installed", "absent"}
                    else "unknown"
                ),
                "desiredSha256": desired_daemon,
                "installedSha256": installed_daemon.get("sha256"),
            }
            desired_by_target = {
                record["target"]: {
                    output["path"]: output
                    for output in record.get("outputs", [])
                }
                for record in artifact_records
            }
            for name, (output_path, remote_path, mode) in (
                _CONVERGENCE_REMOTE_ARTIFACTS.items()
            ):
                desired_output = desired_by_target.get(name, {}).get(output_path)
                observed = (
                    remote_identities[name]
                    if remote_identities is not None and name in remote_identities
                    else self._remote_file_identity(
                        remote_path,
                        require_arm64_elf=True,
                    )
                )
                deploy_components[name] = {
                    "state": (
                        "matching"
                        if isinstance(desired_output, Mapping)
                        and observed.get("sha256") == desired_output.get("sha256")
                        and observed.get("mode") == mode
                        and observed.get("architecture") == "arm64"
                        else "drift"
                        if isinstance(desired_output, Mapping)
                        else "unknown"
                    ),
                    "desiredSha256": (
                        desired_output.get("sha256")
                        if isinstance(desired_output, Mapping)
                        else None
                    ),
                    "installedSha256": observed.get("sha256"),
                }
            inspection_status: Optional[dict[str, Any]] = None
            try:
                client = self.daemon_client(timeout=3.0)
                bootstrap = client.bootstrap_status(timeout=3.0)
                desired_status = client.proxy_status(timeout=3.0)
                if (
                    desired_status.get("ok") is True
                    and desired_status.get("stateReadable") is not False
                ):
                    proxy_desired = desired_status
                direct_location = client.location_status(timeout=3.0)
                if direct_location.get("ok") is True:
                    location_runtime_status = direct_location
                if bootstrap.get("state") in {"ready", "degraded", "failed"}:
                    sentinel = self.data_sentinel(create=False)
                try:
                    inspection_status = client.inspection_status(timeout=3.0)
                except Exception:
                    inspection_status = None
            except Exception:
                bootstrap = None
            host_generated_frida = bool(self._instance_generated_frida_scripts())
            inspection_dirty = bool(
                host_generated_frida
                or not isinstance(inspection_status, Mapping)
                or inspection_status.get("ok") is not True
                or inspection_status.get("inspectionClean") is not True
            )
            if inspection_dirty:
                if daemon_component.get("state") == "matching":
                    daemon_component["state"] = "pending"
                daemon_component["inspectionClean"] = False
                if isinstance(inspection_status, Mapping):
                    daemon_component["inspection"] = dict(inspection_status)
            elif isinstance(inspection_status, Mapping):
                daemon_component["inspectionClean"] = True
                daemon_component["inspection"] = dict(inspection_status)
            try:
                proxy_engine = self._proxy_root_json("status")
            except Exception:
                proxy_engine = None
        components = (
            bootstrap.get("components")
            if isinstance(bootstrap, Mapping)
            and isinstance(bootstrap.get("components"), Mapping)
            else {}
        )
        if state == "running" and location_state == "matching":
            location_daemon = (
                components.get("location")
                if isinstance(components.get("location"), Mapping)
                else None
            )
            location_active = (
                location_host.get("active")
                if isinstance(location_host.get("active"), Mapping)
                else None
            )
            expected_location_epoch = (
                location_runtime_epoch(container_id)
                if isinstance(container_id, str)
                else None
            )
            if (
                not isinstance(location_daemon, Mapping)
                or not isinstance(location_runtime_status, Mapping)
                or not isinstance(location_active, Mapping)
                or location_daemon.get("ok") is not True
                or location_daemon.get("state") != "ready"
                or location_daemon.get("configured") is not True
                or location_runtime_status.get("state") != "active"
                or location_runtime_status.get("profileDigest")
                != location_active.get("profileDigest")
                or not isinstance(expected_location_epoch, str)
                or location_runtime_status.get("runtimeEpoch")
                != expected_location_epoch
                or location_active.get("lastValidatedRuntimeEpoch")
                != expected_location_epoch
            ):
                location_state = "drift"
        if state == "running" and location_state == "matching" and isinstance(
            location_runtime_status, Mapping
        ):
            # The staged daemon state must carry the configured data-call DNS;
            # a state written before dnses existed is re-staged once so the
            # daemon picks the list up (one recreate through the pending path).
            android_dnses = location_runtime_status.get("dnses")
            if location_runtime_status.get("ok") is True and android_dnses != list(
                self.cfg.network_dns_servers
            ):
                location_state = "pending"
        proxy_daemon = (
            components.get("proxy")
            if isinstance(components.get("proxy"), Mapping)
            else None
        )
        proxy_generation = (
            proxy_desired.get("generation")
            if isinstance(proxy_desired, Mapping)
            and isinstance(proxy_desired.get("generation"), int)
            and not isinstance(proxy_desired.get("generation"), bool)
            else proxy_daemon.get("generation")
            if isinstance(proxy_daemon, Mapping)
            and isinstance(proxy_daemon.get("generation"), int)
            else proxy_engine.get("generation")
            if isinstance(proxy_engine, Mapping)
            and isinstance(proxy_engine.get("generation"), int)
            else None
        )
        proxy_state = (
            "matching"
            if isinstance(proxy_engine, Mapping)
            and proxy_engine.get("ok") is True
            and (
                proxy_engine.get("dataPlaneVerified") is True
                or proxy_engine.get("phase") in {"off", "disabled"}
            )
            else "pending"
            if isinstance(proxy_daemon, Mapping)
            else "unknown"
        )
        pending = self._observe_pending_operations()
        control_plane_record = self._read_control_plane_record()
        control_plane_ready = bool(
            state == "running"
            and container_id is not None
            and started_at is not None
            and isinstance(control_plane_record, Mapping)
            and control_plane_record.get("containerId") == container_id
            and control_plane_record.get("startedAt") == started_at
        )
        try:
            legacy_record = self._legacy_engine_record()
        except StorageError:
            legacy_record = {"invalid": "true"}
        fresh_preseed_eligible = bool(
            state == "absent"
            and storage_state is None
            and legacy_record is None
            and volume is None
            and self._canonical_fingerprint_profile() is not None
        )
        return {
            "schema": "dev.xenoid.convergence-observation/v1",
            "instanceId": self.context.instance_id,
            "controlPlane": {
                "ready": control_plane_ready,
                "observedStartedAt": started_at,
                "recordedStartedAt": (
                    control_plane_record.get("startedAt")
                    if isinstance(control_plane_record, Mapping)
                    else None
                ),
            },
            "skipBuild": bool(skip_build),
            "artifactTargets": artifact_targets,
            "artifactRecords": artifact_records,
            "desiredImageInputSha256": (
                desired_image.get("inputSha256")
                if isinstance(desired_image, Mapping)
                else None
            ),
            "desiredImageBootInputSha256": (
                desired_image.get("bootInputSha256")
                if isinstance(desired_image, Mapping)
                else None
            ),
            "selectedImageRecord": selected_image,
            "imageError": image_error,
            "runtime": {
                "state": state,
                "containerId": container_id,
                "imageId": image_id,
                "startedAt": started_at,
                "ownershipValid": ownership_valid,
                "integrationIdentityValid": integration_valid,
                "storageValid": (
                    storage.get("ok") is True
                    or state == "absent"
                    and storage.get("error") == "storage_not_initialized"
                ),
                "storageMigrationRequired": storage.get("migrationRequired") is True,
                "createSpecMatches": create_spec,
                "networkMatches": network_matches,
                "volumeMatches": volume_matches,
                "imageInputSha256": image_input,
                "imageBootInputSha256": image_boot,
                "dataUuid": data_uuid,
                "rootfsUuid": rootfs_uuid,
                "bootSeedRequired": (
                    identity.get("initialized") is not True
                    and not fresh_preseed_eligible
                ),
                "freshPreseedEligible": fresh_preseed_eligible,
                "adb": adb_observation,
                "boot": boot_observation,
                "storageSentinel": sentinel,
            },
            "components": {
                "daemon": daemon_component,
                "deploy": deploy_components,
                "identity": {
                    "state": identity_state,
                    "containerEpoch": identity.get("containerEpoch"),
                    "phase": identity.get("phase"),
                    "status": identity,
                },
                "location": {
                    "state": location_state,
                    "host": location_host,
                    "daemon": components.get("location"),
                },
                "proxy": {
                    "state": proxy_state,
                    "generation": proxy_generation,
                    "enabled": (
                        proxy_desired.get("enabled")
                        if isinstance(proxy_desired, Mapping)
                        and isinstance(proxy_desired.get("enabled"), bool)
                        else None
                    ),
                    "quarantineRequired": (
                        False
                        if state == "absent"
                        else proxy_state != "matching"
                    ),
                    "daemon": proxy_daemon,
                    "engine": proxy_engine,
                },
                "keybox": {
                    "state": (
                        "matching"
                        if isinstance(components.get("keybox"), Mapping)
                        and components["keybox"].get("ok") is True
                        else "drift"
                        if isinstance(components.get("keybox"), Mapping)
                        else "unknown"
                    ),
                    "status": components.get("keybox"),
                },
                "camera": {
                    "state": (
                        "matching"
                        if isinstance(components.get("camera"), Mapping)
                        and components["camera"].get("ok") is True
                        else "drift"
                        if isinstance(components.get("camera"), Mapping)
                        else "unknown"
                    ),
                    "status": components.get("camera"),
                },
                "google": {
                    "state": "matching" if google.get("ready") is True else "drift",
                    "bindingReady": google.get("ready"),
                    "status": google,
                },
                "protection": {
                    "state": protection_state,
                    "expectedDigest": protection.get("expectedDigest"),
                    "currentDigest": protection.get("currentDigest"),
                    "replacementRequired": protection.get("replacementRequired"),
                    "maintenanceRequired": protection.get("maintenanceRequired"),
                    "siblingRuntimeActive": protection.get("siblingRuntimeActive"),
                    "error": protection_error,
                    "observed": protection,
                },
            },
            "acceptanceChecks": list(_CONVERGENCE_ACCEPTANCE_CHECKS),
            "pending": pending,
            "lease": {
                "state": self.lease.state,
                "transactionId": self.lease.transaction_id,
                "resourceTag": self.lease.resource_tag,
            },
            "storage": storage,
            "legacyTokenMigrationPending": self.legacy_token_migration_pending(),
        }

    def acceptance_context(self) -> dict[str, Any]:
        observation = self.observe_convergence(skip_build=True)
        runtime = observation["runtime"]
        proxy = observation["components"]["proxy"]
        protection = observation["components"]["protection"]
        return {
            "manager": self,
            "context": self.context,
            "observation": observation,
            "expected": {
                "containerId": runtime.get("containerId"),
                "imageId": runtime.get("imageId"),
                "dataUuid": runtime.get("dataUuid"),
                "rootfsUuid": runtime.get("rootfsUuid"),
                "imageInputSha256": runtime.get("imageInputSha256"),
                "imageBootInputSha256": runtime.get("imageBootInputSha256"),
                "proxyGeneration": proxy.get("generation"),
                "protectionDigest": protection.get("expectedDigest"),
            },
        }

    @staticmethod
    def _regeneration_digest(value: Mapping[str, Any]) -> str:
        payload = json.dumps(
            dict(value),
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        return hashlib.sha256(payload).hexdigest()

    def _offline_proxy_identity(self) -> tuple[bool, int]:
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        mountpoint = volume.get("Mountpoint") if isinstance(volume, Mapping) else None
        if not isinstance(mountpoint, str) or not mountpoint.startswith("/"):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "offline proxy storage is unavailable",
            )
        image = f"{mountpoint.rstrip('/')}/{DATA_IMAGE_NAME}"
        def read_private(relative: str) -> Optional[tuple[dict[str, Any], bytes, int]]:
            request = relative.lstrip("/")
            metadata = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"stat {request}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            if metadata.returncode != 0:
                return None
            text = str(metadata.stdout or "")
            mode = re.search(r"Mode:\s*0*([0-7]{3,4})", text)
            links = re.search(r"Links:\s*(\d+)", text)
            owner = re.search(r"User:\s*(\d+)", text)
            size = re.search(r"Size:\s*(\d+)", text)
            if (
                "Type: regular" not in text
                or mode is None
                or int(mode.group(1), 8) != 0o600
                or links is None
                or int(links.group(1)) != 1
                or owner is None
                or int(owner.group(1)) < 10_000
                or size is None
                or not 0 < int(size.group(1)) <= 16 * 1024 * 1024
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 metadata is unsafe",
                )
            content = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"cat {request}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            raw = str(content.stdout or "").encode("utf-8")
            if content.returncode != 0 or len(raw) != int(size.group(1)):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 object is unreadable",
                )
            try:
                document = json.loads(raw)
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 object is invalid",
                ) from exc
            if not isinstance(document, dict):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 object is invalid",
                )
            return document, raw, int(owner.group(1))

        for root in (
            "/user/0/dev.xenoid.daemon/no_backup/proxy-state/v2",
            "/data/dev.xenoid.daemon/no_backup/proxy-state/v2",
        ):
            active_record = read_private(f"{root}/active.json")
            if active_record is None:
                continue
            active, _, owner = active_record
            if set(active) != {"schemaVersion", "instanceId", "stateId", "keyId"}:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 pointer is invalid",
                )
            state_id = active.get("stateId")
            key_id = active.get("keyId")
            if (
                active.get("schemaVersion") != 2
                or active.get("instanceId") != self.context.instance_id
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 pointer identity is invalid",
                )
            if (
                not isinstance(state_id, str)
                or re.fullmatch(r"[0-9a-f]{64}", state_id) is None
                or not isinstance(key_id, str)
                or re.fullmatch(r"[0-9a-f]{64}", key_id) is None
            ):
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 pointer requires authenticated recovery",
                )
            pending_check = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"stat {root.lstrip('/')}/pending.json")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            if pending_check.returncode == 0:
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 transaction is pending",
                )
            key_request = f"{root.lstrip('/')}/keys/{key_id}.key"
            key_metadata = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"stat {key_request}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            key_text = str(key_metadata.stdout or "")
            if (
                key_metadata.returncode != 0
                or "Type: regular" not in key_text
                or re.search(r"Mode:\s*0*600", key_text) is None
                or re.search(r"Links:\s*1\b", key_text) is None
                or re.search(rf"User:\s*{owner}\b", key_text) is None
                or re.search(r"Size:\s*32\b", key_text) is None
            ):
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 key requires authenticated recovery",
                )
            key_probe = self._engine_host_shell(
                "set -eu; t=$(mktemp); trap 'rm -f \"$t\"' EXIT; "
                + "debugfs -R "
                + shlex.quote(f"dump {key_request} $t")
                + " "
                + shlex.quote(image)
                + " >/dev/null 2>&1; "
                + "printf '%s %s\\n' \"$(stat -c %s -- \"$t\")\" "
                + "\"$(sha256sum \"$t\" | cut -d' ' -f1)\""
            )
            key_fields = str(key_probe.stdout or "").strip().split()
            if (
                key_probe.returncode != 0
                or key_fields != ["32", key_id]
            ):
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 key requires authenticated recovery",
                )
            state_record = read_private(f"{root}/states/{state_id}.json")
            if state_record is None or state_record[2] != owner:
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 state requires authenticated recovery",
                )
            envelope, raw, _ = state_record
            generation = envelope.get("generation")
            enabled = envelope.get("enabled")
            if (
                envelope.get("schemaVersion") == 2
                and isinstance(envelope.get("instanceId"), str)
                and envelope.get("instanceId") != self.context.instance_id
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 state identity is invalid",
                )
            if (
                set(envelope) != {
                    "schemaVersion", "instanceId", "generation", "enabled",
                    "keyId", "sourceIv", "sourceCiphertext",
                }
                or envelope.get("schemaVersion") != 2
                or envelope.get("instanceId") != self.context.instance_id
                or envelope.get("keyId") != key_id
                or hashlib.sha256(raw).hexdigest() != state_id
                or isinstance(generation, bool)
                or not isinstance(generation, int)
                or generation < 0
                or not isinstance(enabled, bool)
            ):
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline proxy v2 state requires authenticated recovery",
                )
            if (
                envelope.get("sourceIv") is not None
                or envelope.get("sourceCiphertext") is not None
                or enabled is not False
            ):
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "offline configured proxy v2 requires authenticated decryption",
                )
            return enabled, generation
        candidates = (
            "/user/0/dev.xenoid.daemon/files/proxy-state/desired-v1.json",
            "/data/dev.xenoid.daemon/files/proxy-state/desired-v1.json",
        )
        for relative in candidates:
            request = relative.lstrip("/")
            metadata = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"stat {request}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            if metadata.returncode != 0:
                continue
            text = str(metadata.stdout or "")
            mode = re.search(r"Mode:\s*0*([0-7]{3,4})", text)
            links = re.search(r"Links:\s*(\d+)", text)
            owner = re.search(r"User:\s*(\d+)", text)
            size = re.search(r"Size:\s*(\d+)", text)
            if (
                "Type: regular" not in text
                or mode is None
                or int(mode.group(1), 8) != 0o600
                or links is None
                or int(links.group(1)) != 1
                or owner is None
                or int(owner.group(1)) < 10_000
                or size is None
                or not 0 < int(size.group(1)) <= 16 * 1024 * 1024
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy state metadata is unsafe",
                )
            content = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"cat {request}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            raw = str(content.stdout or "")
            if (
                content.returncode != 0
                or len(raw.encode("utf-8")) != int(size.group(1))
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy state is unreadable",
                )
            try:
                document = json.loads(raw)
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy state is invalid",
                ) from exc
            if not isinstance(document, Mapping) or set(document) != {
                "schemaVersion",
                "instanceId",
                "generation",
                "enabled",
                "sourceIv",
                "sourceCiphertext",
            }:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy state is invalid",
                )
            generation = document["generation"]
            enabled = document["enabled"]
            source_iv = document["sourceIv"]
            source_ciphertext = document["sourceCiphertext"]
            if (
                document["schemaVersion"] != 1
                or document["instanceId"] not in {
                    None,
                    self.context.instance_id,
                }
                or isinstance(generation, bool)
                or not isinstance(generation, int)
                or not 0 <= generation < (1 << 63)
                or not isinstance(enabled, bool)
                or enabled
                and (
                    not isinstance(source_iv, str)
                    or not isinstance(source_ciphertext, str)
                    or not source_iv
                    or not source_ciphertext
                )
                or not enabled
                and ((source_iv is None) != (source_ciphertext is None))
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy state is invalid",
                )
            if source_iv is not None or source_ciphertext is not None:
                raise IdentityError(
                    "proxy_legacy_live_proof_required",
                    "configured legacy proxy requires live key readability proof",
                )
            return enabled, generation
        for root in (
            "/user/0/dev.xenoid.daemon/no_backup/proxy-state/v2",
            "/data/dev.xenoid.daemon/no_backup/proxy-state/v2",
        ):
            inspected = self._engine_host_shell(
                "debugfs -R "
                + shlex.quote(f"stat {root.lstrip('/')}")
                + " "
                + shlex.quote(image)
                + " 2>/dev/null"
            )
            if inspected.returncode == 0:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "offline proxy v2 state requires exact pointer inspection",
                )
        try:
            host_state_exists = self._proxy_remote_exists(
                self._proxy_manifest_path
            )
        except Exception as exc:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "offline proxy host state is unreadable",
            ) from exc
        if host_state_exists:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "offline proxy host state exists without daemon state",
            )
        return False, 0

    def regeneration_snapshot(self) -> dict[str, Any]:
        """Capture the immutable before-state for one runtime regeneration."""
        self.ensure_instance_lease()
        container, error = self._owned_container_record()
        runtime_state = container.get("State") if isinstance(container, Mapping) else None
        if (
            not isinstance(runtime_state, Mapping)
            or runtime_state.get("Running") is not True
        ):
            raise IdentityError(
                "device_runtime_not_running",
                error or "device regeneration requires one running owned runtime",
            )
        container_id = str(container.get("Id") or "") if isinstance(container, Mapping) else ""
        pinned_container_epoch = _pkg().container_epoch(container_id) if re.fullmatch(
            r"[0-9a-f]{64}", container_id
        ) is not None else ""
        if not pinned_container_epoch:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "owned runtime identity is unavailable for regeneration",
            )
        image_id = str(container.get("Image") or "") if isinstance(container, Mapping) else ""
        image, _ = self._inspect_docker_object("image", image_id)
        image_config = image.get("Config") if isinstance(image, Mapping) else None
        image_labels = (
            image_config.get("Labels") if isinstance(image_config, Mapping) else None
        )
        image_input = (
            image_labels.get(_RUNTIME_INPUT_LABEL)
            if isinstance(image_labels, Mapping)
            else None
        )
        image_boot_input = (
            image_labels.get(_RUNTIME_BOOT_INPUT_LABEL)
            if isinstance(image_labels, Mapping)
            else None
        )
        if (
            re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
            or not isinstance(image, Mapping)
            or image.get("Id") != image_id
            or not isinstance(image_labels, Mapping)
            or image_labels.get(_RUNTIME_SCHEMA_LABEL) != "1"
            or not isinstance(image_input, str)
            or _SHA256_PATTERN.fullmatch(image_input) is None
            or not isinstance(image_boot_input, str)
            or _SHA256_PATTERN.fullmatch(image_boot_input) is None
            or not self._container_matches_lease(
                container,
                image_identity={"ok": True},
            )
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "owned runtime image identity is unavailable for regeneration",
            )
        identity = _pkg().DeviceIdentityStore(self.context).load()
        if identity is None:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity must be initialized before regeneration",
            )
        selected_boot = identity.get("pending") or identity.get("active")
        if not isinstance(selected_boot, Mapping) or not selected_boot.get("bootId"):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "boot-scoped identity must be initialized before regeneration",
            )
        if selected_boot.get("containerEpoch") != pinned_container_epoch:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity belongs to a different runtime",
            )
        from ..location import LocationStateStore

        location = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers).load()
        active_location = location.get("active") if isinstance(location, Mapping) else None
        if not isinstance(active_location, Mapping):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "location identity must be initialized before regeneration",
            )
        try:
            client = self.daemon_client(timeout=15.0)
            bootstrap = client.bootstrap_status(timeout=15.0)
        except Exception as exc:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "daemon component state is unavailable for regeneration",
            ) from exc
        runtime_epoch = bootstrap.get("runtimeEpoch")
        if (
            bootstrap.get("ok") is not True
            or not isinstance(runtime_epoch, str)
            or re.fullmatch(r"[0-9a-f]{64}", runtime_epoch) is None
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "daemon component state is unavailable for regeneration",
            )

        def shell_read(command: str) -> str:
            result = self.docker_exec(["sh", "-c", command], timeout=10)
            if result.get("ok") is not True:
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "runtime identity surface is unreadable for regeneration",
                )
            return str(result.get("stdout", "")).strip()

        self.assert_regeneration_single_user()
        fsid = shell_read(
            "cat /data/local/tmp/xenoid-profile/statfs_fsid 2>/dev/null || true"
        )
        if re.fullmatch(r"[0-9a-f]{16}", fsid) is None:
            fsid = "0" * 16
        bluetooth = shell_read("settings get secure bluetooth_address")
        bluetooth_valid = shell_read("settings get secure bluetooth_addr_valid")
        if (
            bluetooth_valid != "1"
            or re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", bluetooth) is None
        ):
            bluetooth = "02:00:00:00:00:00"
        drm_id = shell_read(
            "cat /data/local/tmp/xenoid-profile/drm_device_unique_id 2>/dev/null || true"
        )
        if re.fullmatch(r"[0-9a-f]{32}", drm_id) is None:
            drm_id = "0" * 32
        device_name = shell_read("settings get global device_name")
        if not device_name or device_name == "null":
            device_name = _runtime_archetype(self).model
        hostname = shell_read("getprop net.hostname")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", hostname) is None:
            hostname = "localhost"
        try:
            binding = _pkg().GoogleBindingStore(self.context, self.lease).load()
            if binding is None:
                spec = _pkg().resolve_google_runtime_spec(
                    self.context,
                    self.cfg,
                    "status",
                    require_assets=False,
                    runtime_api=_runtime_archetype(self).api_level,
                )
                binding_identity: Mapping[str, Any] = _pkg().expected_binding_identity(spec)
            else:
                binding_identity = {
                    key: binding[key]
                    for key in (
                        "provider",
                        "release",
                        "specSha256",
                        "dataCompatibilitySha256",
                    )
                }
        except GoogleServicesError as exc:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "Google binding state is unavailable for regeneration",
            ) from exc
        if self.cfg.google_services_provider == PROVIDER_NONE:
            advertising_id_digest = ""
            gsf_android_id_digest = ""
        else:
            # The pre-journal baseline must be strictly non-repairing: inspect
            # never binds/starts GMS, clears LAT, or publishes durable state.
            google_identity = client.google_identity_inspect(timeout=60.0)
            advertising_id_digest = google_identity.get("advertisingIdSha256")
            gsf_android_id_digest = google_identity.get("gsfAndroidIdSha256")
            if (
                google_identity.get("ok") is not True
                or not isinstance(advertising_id_digest, str)
                or _SHA256_PATTERN.fullmatch(advertising_id_digest) is None
                or gsf_android_id_digest is not None
                and (
                    not isinstance(gsf_android_id_digest, str)
                    or _SHA256_PATTERN.fullmatch(gsf_android_id_digest) is None
                )
            ):
                inspect_error = google_identity.get("error")
                code = (
                    inspect_error
                    if google_identity.get("ok") is not True
                    and isinstance(inspect_error, str)
                    and inspect_error.startswith("google_identity_")
                    and re.fullmatch(r"[a-z][a-z0-9_]*", inspect_error) is not None
                    else "device_regeneration_state_invalid"
                )
                raise IdentityError(
                    code,
                    "app-visible Google identity is unavailable for regeneration",
                )
            if gsf_android_id_digest is None:
                gsf_android_id_digest = ""
        # Pin the exact shared-protection deployment the verified preflight
        # proved: a resume after an engine reboot must restore this digest,
        # never whatever the then-current checkout would compute.
        protection = self.shared_protection_status()
        protection_engine_id = protection.get("engineId")
        protection_digest = protection.get("expectedDigest")
        if (
            protection.get("ok") is not True
            or not isinstance(protection_engine_id, str)
            or re.fullmatch(r"[0-9A-Za-z:._-]{4,128}", protection_engine_id)
            is None
            or not isinstance(protection_digest, str)
            or _SHA256_PATTERN.fullmatch(protection_digest) is None
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "shared protection state is unavailable for regeneration",
            )
        return {
            "imageId": image_id,
            "imageInputSha256": image_input,
            "imageBootInputSha256": image_boot_input,
            "containerId": container_id,
            "containerEpoch": pinned_container_epoch,
            "runtimeEpoch": runtime_epoch,
            "stableDigest": _pkg().stable_identity_digest(identity["stable"]),
            "simEpoch": str(location["simEpoch"]),
            "locationDigest": str(active_location["profileDigest"]),
            "bootId": str(selected_boot["bootId"]),
            "statfsFsid": fsid,
            "bluetoothAddress": bluetooth,
            "deviceName": device_name,
            "hostname": hostname,
            "googleBindingDigest": self._regeneration_digest(binding_identity),
            "drmDeviceUniqueId": drm_id,
            "advertisingIdDigest": advertising_id_digest,
            "gsfAndroidIdDigest": gsf_android_id_digest,
            "protectionEngineId": protection_engine_id,
            "protectionExpectedDigest": protection_digest,
        }

    def assert_regeneration_single_user(self) -> None:
        """Fail closed when the runtime has any secondary Android user.

        Per-user state keeps the pre-rotation identity, so regeneration is
        only defined for a single-user device. The guard runs at snapshot
        time and again on every resume, before any rehydration mutates
        user-0 identity surfaces.
        """
        read = self.docker_exec(
            [
                "sh",
                "-c",
                "for d in /data/system/users/*; do "
                "[ -d \"$d\" ] || continue; u=${d##*/}; "
                "case \"$u\" in ''|*[!0-9]*) continue;; esac; "
                "[ \"$u\" = 0 ] || echo \"$u\"; done",
            ],
            timeout=10,
        )
        if read.get("ok") is not True:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "runtime user inventory is unreadable for regeneration",
            )
        if str(read.get("stdout", "")).strip():
            raise IdentityError(
                "device_regeneration_multi_user_unsupported",
                "device regeneration requires a single Android user",
            )

    def status(self) -> dict[str, Any]:
        """Strictly observational status with one actionable recommendation."""
        self.ensure_instance_lease()
        selected = {
            **self.context.public_dict(),
            "container": self.lease.container_name,
            "volume": self.lease.volume_name,
            "adbTarget": self.adb_target,
            "daemonPort": self.lease.host_daemon_port,
        }
        if _pkg().which("docker") is None:
            return {
                "ok": False,
                "error": "docker not found",
                "instance": selected,
                "recommendedAction": "resource-conflict",
                "driftReasons": ["engine_unavailable"],
            }
        observation = self.observe_convergence(skip_build=True)
        self._last_status_observation = observation
        runtime = observation["runtime"]
        components = observation["components"]
        pending = observation["pending"]
        drift: list[str] = []
        recommended = "no-op"
        if isinstance(pending.get("regeneration"), Mapping):
            regeneration = pending["regeneration"]
            if regeneration.get("error") is not None:
                recommended = "resource-conflict"
                drift.append("regeneration_journal_invalid")
            else:
                recommended = (
                    "legacy-regeneration-recovery"
                    if regeneration.get("phase") == "legacy_pending"
                    else "resume"
                )
                drift.append("device_regeneration_pending")
        elif isinstance(pending.get("convergence"), Mapping):
            convergence = pending["convergence"]
            if convergence.get("error") is not None:
                recommended = "resource-conflict"
                drift.append("convergence_journal_invalid")
            else:
                recommended = "resume"
                drift.append("convergence_pending")
        elif observation.get("legacyTokenMigrationPending") is True:
            recommended = "resume"
            drift.append("legacy_token_migration_pending")
        elif runtime.get("ownershipValid") is not True and runtime.get("state") != "absent":
            recommended = "resource-conflict"
            drift.append("container_ownership_invalid")
        elif runtime.get("storageValid") is not True:
            recommended = "resource-conflict"
            drift.append("storage_invalid")
        elif observation.get("artifactTargets"):
            recommended = "image-required"
            drift.append("artifact_inputs_stale")
        elif observation.get("selectedImageRecord") is None:
            recommended = "image-required"
            drift.append("runtime_image_unavailable")
        elif runtime.get("state") == "absent":
            recommended = "create"
            drift.append("container_absent")
        elif runtime.get("createSpecMatches") is not True:
            recommended = "recreate"
            drift.append("create_spec_mismatch")
        elif runtime.get("imageBootInputSha256") != observation.get(
            "desiredImageBootInputSha256"
        ):
            recommended = "recreate"
            drift.append("boot_image_mismatch")
        elif runtime.get("state") == "stopped":
            recommended = "start"
            drift.append("container_stopped")
        elif (
            runtime.get("state") == "running"
            and isinstance(observation.get("controlPlane"), Mapping)
            and observation["controlPlane"].get("ready") is False
        ):
            recommended = "start"
            drift.append("control_plane_restart_required")
        elif components["daemon"].get("state") == "incompatible":
            recommended = "daemon-incompatible"
            drift.append("daemon_identity_incompatible")
        elif components["daemon"].get("state") == "drift":
            recommended = "daemon-only"
            drift.append("daemon_apk_drift")
        elif any(
            isinstance(value, Mapping) and value.get("state") == "drift"
            for value in components["deploy"].values()
        ):
            recommended = "helper-only"
            drift.append("helper_digest_drift")
        elif components["proxy"].get("state") in {"pending", "drift", "incompatible"}:
            recommended = "proxy-recovery"
            drift.append("proxy_not_converged")
        elif components["protection"].get("state") != "matching":
            recommended = "protection-maintenance"
            drift.append("shared_protection_drift")
        running = runtime.get("state") == "running"
        valid_stopped = bool(
            runtime.get("state") == "stopped"
            and runtime.get("ownershipValid") is True
            and runtime.get("storageValid") is True
            and runtime.get("createSpecMatches") is True
        )
        ok = bool(
            recommended
            not in {
                "resource-conflict",
                "daemon-incompatible",
                "legacy-regeneration-recovery",
            }
            and (
                running
                or valid_stopped
                or runtime.get("state") == "absent"
                and runtime.get("storageValid") is True
            )
        )
        return {
            "ok": ok,
            "running": running,
            "rows": [],
            "adb": runtime.get("adb"),
            "instance": selected,
            "runtimeIdentity": {
                "instanceId": self.context.instance_id,
                "containerId": runtime.get("containerId"),
                "imageId": runtime.get("imageId"),
                "dataUuid": runtime.get("dataUuid"),
                "rootfsUuid": runtime.get("rootfsUuid"),
                "runtimeEpoch": (
                    components["proxy"].get("daemon", {}).get("runtimeEpoch")
                    if isinstance(components["proxy"].get("daemon"), Mapping)
                    else None
                )
                or (
                    components["proxy"].get("engine", {}).get("runtimeEpoch")
                    if isinstance(components["proxy"].get("engine"), Mapping)
                    else None
                ),
                "protectionDigest": components["protection"].get("currentDigest"),
            },
            "storage": observation.get("storage"),
            "identity": components["identity"].get("status"),
            "googleServices": components["google"].get("status"),
            "runtimeImage": observation.get("selectedImageRecord"),
            "runtimeImageIdentity": {
                "containerImageSha256": runtime.get("imageId"),
                "containerInputSha256": runtime.get("imageInputSha256"),
                "containerBootInputSha256": runtime.get("imageBootInputSha256"),
                "desiredInputSha256": observation.get(
                    "desiredImageInputSha256"
                ),
                "desiredBootInputSha256": observation.get(
                    "desiredImageBootInputSha256"
                ),
            },
            "containerContractMatches": runtime.get("createSpecMatches"),
            "migrationPending": observation.get("legacyTokenMigrationPending") is True,
            "recommendedAction": recommended,
            "driftReasons": drift,
            "pendingJournalPhase": (
                pending["convergence"].get("phase")
                if isinstance(pending.get("convergence"), Mapping)
                else pending["regeneration"].get("phase")
                if isinstance(pending.get("regeneration"), Mapping)
                else None
            ),
            "pending": pending,
            "cache": {
                "artifactTargets": observation.get("artifactTargets"),
                "artifactRecords": observation.get("artifactRecords"),
                "selectedImageInputSha256": (
                    observation.get("selectedImageRecord") or {}
                ).get("inputSha256"),
            },
            "location": {
                "state": components["location"].get("state"),
                "country": (
                    components["location"]["host"].get("activeCountry")
                    or components["location"]["host"].get("desiredCountry")
                    if isinstance(components["location"].get("host"), Mapping)
                    else None
                ),
            },
            "proxy": {
                "state": components["proxy"].get("state"),
                "enabled": components["proxy"].get("enabled"),
                "healthy": (
                    components["proxy"].get("state") == "matching"
                    if components["proxy"].get("enabled") is True
                    else None
                ),
            },
            "protection": components["protection"],
            "observationSchema": observation.get("schema"),
        }
