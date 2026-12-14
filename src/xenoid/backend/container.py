# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import base64
import hashlib
import json
import re
import secrets
import shlex
from typing import Any, Mapping, Optional

from ..config import InstanceError
from ..device_identity import IdentityError
from ..google_services import GoogleServicesError
from ..storage import StorageError

from ._constants import (
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _SHA256_PATTERN,
    _pkg,
    _runtime_archetype,
)


class ContainerMixin:
    def resolve_gpu_plan(self) -> dict[str, Any]:
        """Resolve the pinned redroid host/guest GPU mode without silently downgrading drm."""
        mode = self.cfg.gpu_mode
        requested_node = self.cfg.gpu_render_node
        if mode == "guest" or (mode == "auto" and self.cfg.backend != "linux-docker"):
            return {
                "ok": True,
                "mode": "guest",
                "renderNode": "",
                "devices": [],
                "bootArgs": ["androidboot.redroid_gpu_mode=guest"],
            }
        host_nodes: list[str] = []
        probe = self._engine_host_shell(
            "set -eu; for node in /dev/dri/renderD*; do "
            "[ -c \"$node\" ] && printf '%s\\n' \"$node\"; done",
            timeout=10,
        )
        if probe.returncode == 0:
            for line in str(probe.stdout or "").splitlines():
                if re.fullmatch(r"/dev/dri/renderD(?:12[8-9]|1[3-9][0-9]|2[0-4][0-9]|25[0-5])", line):
                    host_nodes.append(line)
        if requested_node and requested_node not in host_nodes:
            return {"ok": False, "error": "gpu_device_unavailable", "requestedNode": requested_node}
        selected_node = requested_node or (host_nodes[0] if host_nodes else "")
        if mode == "drm":
            if not selected_node:
                return {"ok": False, "error": "gpu_device_unavailable"}
            resolved = "host"
        elif mode == "auto" and self.cfg.backend == "linux-docker" and selected_node:
            resolved = "host"
        else:
            resolved = "guest"
        return {
            "ok": True,
            "mode": resolved,
            "renderNode": selected_node if resolved == "host" else "",
            "devices": ["/dev/dri:/dev/dri"] if resolved == "host" else [],
            "bootArgs": [f"androidboot.redroid_gpu_mode={resolved}"]
            + ([f"androidboot.redroid_gpu_node={selected_node}"] if selected_node and resolved == "host" else []),
        }

    def _android_boot_command(self, *, scope_nonce: Optional[str] = None) -> list[str]:
        gpu = self.resolve_gpu_plan()
        if gpu.get("ok") is not True:
            raise InstanceError(
                str(gpu.get("error") or "gpu_device_unavailable"),
                "the requested GPU render node is not available on the engine host",
            )
        arch = _runtime_archetype(self)
        return [
            f"androidboot.redroid_width={arch.display_width}",
            f"androidboot.redroid_height={arch.display_height}",
            f"androidboot.redroid_dpi={arch.display_dpi}",
            f"androidboot.redroid_fps={self.cfg.display_refresh_hz}",
            f"androidboot.display_refresh={self.cfg.display_refresh_hz}",
            *gpu["bootArgs"],
            f"androidboot.hardware={arch.hardware}",
            f"androidboot.hardware.sku={arch.sku}",
            f"service.adb.tcp.port={self.lease.android_adb_port}",
            "androidboot.use_memfd=true",
            "androidboot.use_redroid_c2=1",
            "androidboot.mode=normal",
            *([f"xenoid.scope_nonce={scope_nonce}"] if scope_nonce is not None else []),
        ]

    def _container_resource_args(self) -> list[str]:
        gpu = self.resolve_gpu_plan()
        if gpu.get("ok") is not True:
            raise InstanceError(str(gpu.get("error") or "gpu_device_unavailable"))
        cpu = format(self.cfg.cpus, ".3f").rstrip("0").rstrip(".")
        return [
            "--memory", f"{self.cfg.memory_mb}m",
            "--cpus", cpu,
            "--shm-size", f"{self.cfg.shm_size_mb}m",
            "--pids-limit", str(self.cfg.pids_limit),
            *(["--device", *gpu["devices"]] if gpu["devices"] else []),
        ]

    def _container_resource_identity(self) -> str:
        return hashlib.sha256(json.dumps({
            "gpu": self.resolve_gpu_plan(),
            "displayRefreshHz": self.cfg.display_refresh_hz,
            "memoryMb": self.cfg.memory_mb,
            "cpus": self.cfg.cpus,
            "shmSizeMb": self.cfg.shm_size_mb,
            "pidsLimit": self.cfg.pids_limit,
            "cgroupns": "private",
        }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def _runtime_scope_nonce_path(self) -> Path:
        return self.context.state_root / "runtime-scope.json"

    def _runtime_scope_nonce(self) -> Optional[str]:
        try:
            payload = json.loads(self._runtime_scope_nonce_path().read_text())
            nonce = payload.get("nonce") if isinstance(payload, dict) else None
            return nonce if isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{32}", nonce) else None
        except (OSError, ValueError, TypeError):
            return None

    def _new_runtime_scope_nonce(self) -> str:
        nonce = secrets.token_hex(16)
        path = self._runtime_scope_nonce_path()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(json.dumps({"nonce": nonce}, sort_keys=True) + "\n")
        path.chmod(0o600)
        return nonce

    def docker_create_command(self) -> list[str]:
        dns_args = [
            argument
            for address in self.cfg.network_dns_servers
            for argument in ("--dns", address)
        ]
        boot_command = self._android_boot_command(
            scope_nonce=self._runtime_scope_nonce() or "pending"
        )
        return [
            *self.docker_base_cmd(),
            "create",
            "--privileged",
            "--cgroupns=private",
            "--restart=no",
            "--name",
            self.lease.container_name,
            *self._owner_label_args(),
            *self._google_label_args(),
            *self._runtime_image_label_args(),
            "--label", f"dev.xenoid.resource_spec_sha256={self._container_resource_identity()}",
            *self._container_resource_args(),
            "-p",
            f"127.0.0.1:{self.lease.host_adb_port}:{self.lease.android_adb_port}",
            "-v",
            f"{self.lease.volume_name}:/data",
            "--network",
            self.lease.network_name,
            "--ip",
            self.lease.ipv4_address,
            "--ip6",
            self.lease.ipv6_address,
            "--mac-address",
            self.lease.mac_address,
            *dns_args,
            *self.cfg.extra_docker_args,
            *self.binder_volume_args(),
            self.effective_image(),
            *boot_command,
        ]

    def _container_has_lease_owner(self, container: dict[str, Any]) -> bool:
        config = container.get("Config")
        labels = config.get("Labels") if isinstance(config, dict) else None
        return (
            isinstance(container.get("Id"), str)
            and bool(container["Id"])
            and str(container.get("Name", "")).removeprefix("/")
            == self.lease.container_name
            and isinstance(labels, dict)
            and all(
                labels.get(key) == value
                for key, value in self.lease.owner_labels.items()
            )
        )

    def _container_matches_lease(
        self,
        container: dict[str, Any],
        *,
        image_identity: Optional[Mapping[str, Any]] = None,
    ) -> bool:
        config = container.get("Config")
        host_config = container.get("HostConfig")
        network_settings = container.get("NetworkSettings")
        if (
            not isinstance(config, dict)
            or not isinstance(host_config, dict)
            or not isinstance(network_settings, dict)
        ):
            return False
        restart_policy = host_config.get("RestartPolicy")
        port_bindings = host_config.get("PortBindings")
        adb_bindings = (
            port_bindings.get(f"{self.lease.android_adb_port}/tcp")
            if isinstance(port_bindings, dict)
            else None
        )
        expected_adb_binding = {
            "HostIp": "127.0.0.1",
            "HostPort": str(self.lease.host_adb_port),
        }
        mounts = container.get("Mounts")
        owns_data_mount = (
            isinstance(mounts, list)
            and any(
                isinstance(mount, dict)
                and mount.get("Type") == "volume"
                and mount.get("Name") == self.lease.volume_name
                and mount.get("Destination") == "/data"
                for mount in mounts
            )
        )
        networks = network_settings.get("Networks")
        endpoint = (
            networks.get(self.lease.network_name)
            if isinstance(networks, dict)
            else None
        )
        ipam_config = endpoint.get("IPAMConfig") if isinstance(endpoint, dict) else None
        ipv4_matches = (
            endpoint.get("IPAddress") == self.lease.ipv4_address
            or (
                not endpoint.get("IPAddress")
                and isinstance(ipam_config, dict)
                and ipam_config.get("IPv4Address") == self.lease.ipv4_address
            )
        ) if isinstance(endpoint, dict) else False
        ipv6_matches = (
            endpoint.get("GlobalIPv6Address") == self.lease.ipv6_address
            or (
                not endpoint.get("GlobalIPv6Address")
                and isinstance(ipam_config, dict)
                and ipam_config.get("IPv6Address") == self.lease.ipv6_address
            )
        ) if isinstance(endpoint, dict) else False
        state = container.get("State")
        stopped = (
            isinstance(state, Mapping)
            and state.get("Running") is False
        )
        observed_mac = str(endpoint.get("MacAddress", "")).lower()
        mac_matches = (
            observed_mac == self.lease.mac_address.lower()
            or (
                stopped
                and not observed_mac
                and ipv4_matches
                and ipv6_matches
            )
        ) if isinstance(endpoint, dict) else False
        labels = config.get("Labels")
        image_identity = (
            self._container_effective_image_identity(container)
            if image_identity is None
            else image_identity
        )
        return (
            self._container_has_lease_owner(container)
            and image_identity.get("ok") is True
            and self._managed_container_labels_match(labels)
            and isinstance(labels, dict)
            and labels.get("dev.xenoid.resource_spec_sha256") == self._container_resource_identity()
            and config.get("Cmd") == self._android_boot_command(
                scope_nonce=self._runtime_scope_nonce() or "pending"
            )
            and host_config.get("AutoRemove") is False
            and host_config.get("Privileged") is True
            and host_config.get("CgroupnsMode") == "private"
            and isinstance(restart_policy, dict)
            and restart_policy.get("Name") == "no"
            and host_config.get("NetworkMode") == self.lease.network_name
            and host_config.get("Dns") == self.cfg.network_dns_servers
            and isinstance(adb_bindings, list)
            and expected_adb_binding in adb_bindings
            and owns_data_mount
            and isinstance(networks, dict)
            and set(networks) == {self.lease.network_name}
            and isinstance(endpoint, dict)
            and ipv4_matches
            and ipv6_matches
            and mac_matches
        )

    def _owned_container_record(
        self,
        *,
        timeout: Optional[float] = None,
    ) -> tuple[Optional[dict[str, Any]], str]:
        container, _ = self._inspect_docker_object(
            "container",
            self.lease.container_name,
            timeout=timeout,
        )
        if container is None:
            return None, "instance container does not exist"
        if not container or not self._container_has_lease_owner(container):
            return None, "Docker container is not owned by this instance"
        return container, ""

    def _owned_container(self) -> tuple[bool, str]:
        container, error = self._owned_container_record()
        return container is not None, error

    def collect_persisted_device_identity(self) -> dict[str, Any]:
        """Read legacy stable identifiers from persistent Android state."""
        command = (
            "set +e; "
            "serial=$(cat /data/local/tmp/xenoid-profile/serial 2>/dev/null); "
            "[ -n \"$serial\" ] || serial=$(getprop ro.serialno); "
            "printf 'serial=%s\\n' \"$serial\"; "
            "printf 'imei=%s\\n' \"$(getprop persist.xenoid.radio.imei)\"; "
            "printf 'imeisv=%s\\n' \"$(getprop persist.xenoid.radio.imeisv)\""
        )
        result = self.docker_exec(["sh", "-c", command], timeout=15)
        if not result.get("ok"):
            return {}
        allowed = {"androidId", "serial", "imei", "imeisv"}
        values: dict[str, str] = {}
        for line in str(result.get("stdout", "")).splitlines():
            key, separator, value = line.partition("=")
            normalized = value.strip()
            if (
                separator
                and key in allowed
                and normalized
                and normalized.lower() != "null"
                and len(normalized) <= 64
            ):
                values[key] = normalized
        return values

    def location_runtime_container_id(self) -> Optional[str]:
        """Owned running container ID used to derive the location runtime epoch."""
        try:
            container, _ = self._owned_container_record()
        except Exception:
            return None
        if container is None:
            return None
        state = container.get("State")
        if not isinstance(state, dict) or state.get("Running") is not True:
            return None
        container_id = container.get("Id")
        if not isinstance(container_id, str) or re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            return None
        return container_id

    def _quiesce_container_safely(
        self,
        container: Mapping[str, Any],
        *,
        expected_container_id: Optional[str] = None,
    ) -> dict[str, Any]:
        container_id = container.get("Id")
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or expected_container_id is not None
            and container_id != expected_container_id
        ):
            return self._storage_error(
                "convergence_state_conflict",
                "owned container identity differs from the journaled runtime",
            )
        if not self._container_has_lease_owner(dict(container)):
            return self._storage_error(
                "resource_conflict",
                "Docker container is not owned by this instance",
            )
        quarantine = self.quarantine_proxy_for_lifecycle()
        result: dict[str, Any] = {
            "ok": False,
            "containerId": container_id,
            "proxyQuarantine": quarantine,
        }
        if quarantine.get("ok") is not True:
            result["error"] = quarantine.get("code", "engine_unavailable")
            return result
        state = container.get("State")
        running = isinstance(state, Mapping) and state.get("Running") is True
        if not running:
            self._invalidate_runtime_caches()
            unregistered = self.shared_protection_manager().unregister_runtime_scope(container_id)
            if unregistered.get("ok") is not True:
                return {
                    **result,
                    "ok": False,
                    "error": str(unregistered.get("error") or "shared_protection_scope_unregister_failed"),
                }
            self._cleanup_adb_runtime_links()
            try:
                tunnel_cleanup = self.close_adb_tunnel()
            except InstanceError as exc:
                return {
                    **result,
                    "ok": False,
                    "error": exc.code,
                    "message": str(exc),
                }
            if tunnel_cleanup.get("present"):
                result["adbTunnelCleanup"] = tunnel_cleanup
            return {
                **result,
                "ok": True,
                "alreadyStopped": True,
                "preserved": True,
            }
        synced = _pkg().run(
            [*self.docker_base_cmd(), "exec", container_id, "sync"],
            timeout=30,
            env=self.docker_env(),
        )
        result["sync"] = {
            "ok": synced.returncode == 0,
            "returncode": synced.returncode,
            "stderr": synced.stderr.strip()[-500:],
        }
        if synced.returncode != 0:
            result["error"] = "container_sync_failed"
            return result
        stopped = _pkg().run(
            [
                *self.docker_base_cmd(),
                "stop",
                "--time",
                "30",
                container_id,
            ],
            timeout=45,
            env=self.docker_env(),
        )
        result["stop"] = {
            "ok": stopped.returncode == 0,
            "returncode": stopped.returncode,
            "stderr": stopped.stderr.strip()[-500:],
        }
        if stopped.returncode != 0:
            result["error"] = "container_stop_failed"
            return result
        self._invalidate_runtime_caches()
        unregistered = self.shared_protection_manager().unregister_runtime_scope(container_id)
        if unregistered.get("ok") is not True:
            result["error"] = str(unregistered.get("error") or "shared_protection_scope_unregister_failed")
            return result
        self._cleanup_adb_runtime_links()
        try:
            tunnel_cleanup = self.close_adb_tunnel()
        except InstanceError as exc:
            result["error"] = exc.code
            result["message"] = str(exc)
            return result
        if tunnel_cleanup.get("present"):
            result["adbTunnelCleanup"] = tunnel_cleanup
        result.update({"ok": True, "stopped": True, "preserved": True})
        return result

    def quiesce_owned_container(
        self,
        expected_container_id: Optional[str] = None,
    ) -> dict[str, Any]:
        self.ensure_instance_lease()
        container, error = self._owned_container_record()
        if container is None:
            return self._storage_error(
                "convergence_state_conflict",
                error,
            )
        return self._quiesce_container_safely(
            container,
            expected_container_id=expected_container_id,
        )

    def _remove_container_safely(
        self,
        container: dict[str, Any],
        *,
        ownership: str,
        expected_container_id: Optional[str] = None,
    ) -> dict[str, Any]:
        quiesced = self._quiesce_container_safely(
            container,
            expected_container_id=expected_container_id,
        )
        result: dict[str, Any] = {
            "ok": False,
            "ownership": ownership,
            "quiesce": quiesced,
        }
        if quiesced.get("ok") is not True:
            result["error"] = quiesced.get("error", "container_stop_failed")
            return result
        container_id = str(quiesced["containerId"])
        removed = _pkg().run(
            [*self.docker_base_cmd(), "rm", container_id],
            timeout=30,
            env=self.docker_env(),
        )
        result["remove"] = {
            "ok": removed.returncode == 0,
            "returncode": removed.returncode,
            "stderr": removed.stderr.strip()[-500:],
        }
        if removed.returncode != 0:
            result["error"] = "container_remove_failed"
            return result
        try:
            cleanup = self.proxy_cleanup()
        except InstanceError as exc:
            cleanup = self._proxy_failure(exc.code)
        except Exception:
            cleanup = self._proxy_failure("engine_unavailable")
        result["proxyCleanup"] = cleanup
        result["ok"] = isinstance(cleanup, dict) and cleanup.get("ok") is True
        result["containerId"] = container_id
        if not result["ok"]:
            result["error"] = "proxy_cleanup_failed"
        return result

    def _remove_owned_container(self, container: dict[str, Any]) -> dict[str, Any]:
        if not self._container_has_lease_owner(container):
            return self._storage_error(
                "resource_conflict",
                "Docker container is not owned by this instance",
            )
        return self._remove_container_safely(container, ownership="lease")

    def _remove_owned_container_for_operation(
        self,
        *,
        expected_container_id: Optional[str],
        operation: str,
    ) -> dict[str, Any]:
        if (
            expected_container_id is not None
            and re.fullmatch(r"[0-9a-f]{64}", expected_container_id) is None
        ):
            return self._storage_error(
                "convergence_state_conflict",
                "journaled container identity is invalid",
            )
        storage = self.storage_status()
        if storage.get("ok") is not True:
            return {
                "ok": False,
                "error": storage.get("error", "storage_identity_mismatch"),
                "storage": storage,
            }
        container, error = self._owned_container_record()
        if container is None:
            if error == "instance container does not exist":
                try:
                    tunnel_cleanup = self.close_adb_tunnel()
                except InstanceError as exc:
                    return {
                        "ok": False,
                        "error": exc.code,
                        "message": str(exc),
                        "containerId": expected_container_id,
                        "operation": operation,
                        "storage": storage,
                    }
                return {
                    "ok": True,
                    "alreadyRemoved": True,
                    "containerId": expected_container_id,
                    "operation": operation,
                    "storage": storage,
                    **(
                        {"adbTunnelCleanup": tunnel_cleanup}
                        if tunnel_cleanup.get("present")
                        else {}
                    ),
                }
            return self._storage_error("resource_conflict", error)
        container_id = str(container.get("Id") or "")
        if expected_container_id is not None and container_id != expected_container_id:
            return self._storage_error(
                "convergence_state_conflict",
                "a third container identity occupies the instance name",
            )
        mounts = container.get("Mounts")
        if not (
            isinstance(mounts, list)
            and any(
                isinstance(mount, Mapping)
                and mount.get("Type") == "volume"
                and mount.get("Name") == self.lease.volume_name
                and mount.get("Destination") == "/data"
                for mount in mounts
            )
        ):
            return self._storage_error(
                "resource_conflict",
                "owned container is not attached to the instance storage",
            )
        removed = self._remove_container_safely(
            container,
            ownership="lease",
            expected_container_id=expected_container_id,
        )
        return {**removed, "operation": operation, "storage": storage}

    def _prepare_location_for_replacement(
        self,
        expected_container_id: Optional[str],
    ) -> dict[str, Any]:
        """Stage and arm pending Location state before the one planned replacement."""
        try:
            from ..cellular import encode_profile_v1
            from ..location import (
                STAGE_SCHEMA,
                LocationError,
                LocationStateStore,
                convergence_action,
                location_runtime_epoch,
            )

            store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
            state = store.load()
            if state is None or not isinstance(state.get("pending"), Mapping):
                return {"ok": True, "skipped": True}
            container, container_error = self._owned_container_record()
            if not isinstance(container, Mapping):
                return {
                    "ok": False,
                    "error": (
                        "convergence_state_conflict"
                        if container_error == "instance container does not exist"
                        else "resource_conflict"
                    ),
                }
            container_id = container.get("Id")
            if (
                not isinstance(container_id, str)
                or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
                or expected_container_id is not None
                and container_id != expected_container_id
            ):
                return {"ok": False, "error": "convergence_state_conflict"}
            epoch = location_runtime_epoch(container_id)
            pending = state["pending"]
            phase = pending.get("phase")
            if phase == "armed":
                if pending.get("restartFromEpoch") == epoch:
                    return {"ok": True, "armed": True, "runtimeEpoch": epoch}
                return {"ok": True, "skipped": True, "runtimeEpoch": epoch}
            if phase == "restarted":
                return {"ok": True, "skipped": True, "runtimeEpoch": epoch}
            container_state = container.get("State")
            if (
                not isinstance(container_state, Mapping)
                or container_state.get("Running") is not True
            ):
                started = self.start_owned_container(
                    expected_container_id=container_id,
                    wait=True,
                    allow_journaled_spec_drift=True,
                )
                if started.get("ok") is not True:
                    return {
                        "ok": False,
                        "error": str(
                            started.get("error")
                            or "location_runtime_start_failed"
                        ),
                    }
            container_id = self.location_runtime_container_id()
            if (
                container_id is None
                or expected_container_id is not None
                and container_id != expected_container_id
            ):
                return {"ok": False, "error": "convergence_state_conflict"}
            epoch = location_runtime_epoch(container_id)
            bootstrap = self.reconcile_bootstrap(timeout=120.0)
            if bootstrap.get("ok") is not True:
                return {
                    "ok": False,
                    "error": str(
                        bootstrap.get("code")
                        or "location_runtime_start_failed"
                    ),
                }
            client = self.daemon_client()
            try:
                android = client.location_status(timeout=10.0)
            except Exception:
                android = None
            decision = convergence_action(state, android, epoch)
            if decision.get("step") != "stage" or decision.get("recreate") is not True:
                return {"ok": False, "error": "location_phase_invalid"}
            profile = store.target_profile(state)
            staged = client.location_stage(
                {
                    "schema": STAGE_SCHEMA,
                    "profile": profile,
                    "encodedProfile": base64.b64encode(
                        encode_profile_v1(profile)
                    ).decode("ascii"),
                    "profileDigest": profile["identityDigest"],
                    "locationKey": profile["locationKey"],
                    "runtimeEpoch": epoch,
                    "gnss": store.target_gnss(state),
                }
            )
            if staged.get("ok") is not True:
                return {"ok": False, "error": "location_stage_failed"}
            current = store.load()
            current_pending = (
                current.get("pending") if isinstance(current, Mapping) else None
            )
            if isinstance(current_pending, Mapping) and current_pending.get("phase") == "new":
                store.mark_staged(epoch)
                current = store.load()
                current_pending = (
                    current.get("pending") if isinstance(current, Mapping) else None
                )
            if not (
                isinstance(current_pending, Mapping)
                and current_pending.get("phase") == "staged"
            ):
                return {"ok": False, "error": "location_phase_invalid"}
            armed = store.arm_restart()
            armed_pending = armed.get("pending")
            if not (
                isinstance(armed_pending, Mapping)
                and armed_pending.get("phase") == "armed"
                and armed_pending.get("restartFromEpoch") == epoch
            ):
                return {"ok": False, "error": "location_phase_invalid"}
            return {"ok": True, "armed": True, "runtimeEpoch": epoch}
        except (LocationError, InstanceError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "location_convergence_failed"),
            }

    def remove_owned_container_for_recreate(
        self,
        expected_container_id: Optional[str] = None,
        *,
        prepare_location: bool = False,
    ) -> dict[str, Any]:
        """Remove only the journaled owned runtime for an explicit replacement."""
        self.ensure_instance_lease()
        if prepare_location:
            prepared = self._prepare_location_for_replacement(expected_container_id)
            if prepared.get("ok") is not True:
                return prepared
        return self._remove_owned_container_for_operation(
            expected_container_id=expected_container_id,
            operation="recreate",
        )

    def remove_owned_container_for_regenerate(
        self,
        expected_container_id: Optional[str] = None,
        *,
        regeneration_capability: Any = None,
    ) -> dict[str, Any]:
        """Remove only the regeneration-journal-owned runtime."""
        self.ensure_instance_lease()
        try:
            regeneration = _pkg().RegenerationJournal(self.context).require_capability(
                regeneration_capability
            )
        except IdentityError as exc:
            return exc.as_dict()
        if expected_container_id != regeneration["before"]["containerId"]:
            return {
                "ok": False,
                "error": "device_regeneration_state_invalid",
                "message": "container removal does not match regeneration before-state",
            }
        return self._remove_owned_container_for_operation(
            expected_container_id=expected_container_id,
            operation="regenerate",
        )

    def delete_owned_runtime(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Release every engine resource owned by this instance.

        Quiesces and removes the owned container, removes the owned data
        volume and Docker network, and runs proxy cleanup so host-side
        routing is released. Shared runtime images and engine-host
        protection are retained. Host-side operator records are removed by
        the caller only after this succeeds. Every step is idempotent so an
        interrupted delete can be retried.
        """
        self.ensure_instance_lease()
        if not dry_run:
            from ..snapshots import SnapshotError, SnapshotStore
            try:
                SnapshotStore(self).assert_runtime_mutation_allowed(self)
            except SnapshotError as exc:
                return {"ok": False, "error": exc.code}
        if _pkg().which("docker") is None:
            return {"ok": False, "error": "docker not found"}
        # docker inspect returning non-zero is indistinguishable between "no such
        # object" and "engine unreachable". If the engine is down, every inspect
        # below would read as absent, the owned container/volume/network would be
        # silently skipped, and the caller would then drop the operator records,
        # orphaning the data volume with no way to reclaim it. Require a reachable
        # engine so a missing object genuinely means absent.
        if not self.engine_reachable():
            return {"ok": False, "error": "engine_unavailable"}
        container, error = self._owned_container_record()
        if container is None and error != "instance container does not exist":
            return {"ok": False, "error": "resource_conflict", "message": error}
        if container is not None and not self._container_has_lease_owner(container):
            return self._storage_error(
                "resource_conflict",
                "Docker container is not owned by this instance",
            )
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        volume_present = isinstance(volume, dict) and bool(volume)
        if volume_present and not self._volume_matches_lease(volume):
            return self._storage_error(
                "resource_conflict",
                "Docker volume is not owned by this instance",
            )
        network, _ = self._inspect_docker_object("network", self.lease.network_name)
        network_present = isinstance(network, dict) and bool(network)
        if network_present and not self._network_matches_lease(network):
            return self._storage_error(
                "resource_conflict",
                "Docker network is not owned by this instance",
            )
        allocated_bytes: Optional[int] = None
        try:
            storage_state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError:
            storage_state = None
        if isinstance(storage_state, dict):
            value = storage_state.get("hostAllocatedBytes")
            if isinstance(value, int) and value >= 0:
                allocated_bytes = value
        result: dict[str, Any] = {
            "ok": True,
            "dryRun": dry_run,
            "container": {
                "name": self.lease.container_name,
                "present": container is not None,
            },
            "volume": {"name": self.lease.volume_name, "present": volume_present},
            "network": {"name": self.lease.network_name, "present": network_present},
            "hostAllocatedBytes": allocated_bytes,
            "retained": {"runtimeImage": "shared", "engineProtection": "shared"},
        }
        if dry_run:
            return result
        if container is not None:
            removal = self._remove_container_safely(container, ownership="lease")
            result["container"]["removed"] = removal.get("ok") is True
            result["proxyCleanup"] = removal.get("proxyCleanup")
            if removal.get("ok") is not True:
                result["ok"] = False
                result["error"] = removal.get("error", "container_remove_failed")
                result["containerRemoval"] = removal
                return result
        else:
            try:
                cleanup = self.proxy_cleanup()
            except InstanceError as exc:
                cleanup = self._proxy_failure(exc.code)
            except Exception:
                cleanup = self._proxy_failure("engine_unavailable")
            result["proxyCleanup"] = cleanup
            if cleanup.get("ok") is not True:
                result["ok"] = False
                result["error"] = "proxy_cleanup_failed"
                return result
            try:
                tunnel_cleanup = self.close_adb_tunnel()
            except InstanceError as exc:
                result["ok"] = False
                result["error"] = exc.code
                result["message"] = str(exc)
                return result
            if tunnel_cleanup.get("present"):
                result["adbTunnelCleanup"] = tunnel_cleanup
        if volume_present:
            removed_volume = _pkg().run(
                [*self.docker_base_cmd(), "volume", "rm", self.lease.volume_name],
                timeout=60,
                env=self.docker_env(),
            )
            if removed_volume.returncode != 0:
                remaining, _ = self._inspect_docker_object("volume", self.lease.volume_name)
                if isinstance(remaining, dict) and remaining:
                    result["ok"] = False
                    result["error"] = "volume_remove_failed"
                    result["volume"]["removeStderr"] = (removed_volume.stderr or "").strip()[-500:]
                    return result
            result["volume"]["removed"] = True
        if network_present:
            removed_network = _pkg().run(
                [*self.docker_base_cmd(), "network", "rm", self.lease.network_name],
                timeout=30,
                env=self.docker_env(),
            )
            if removed_network.returncode != 0:
                remaining, _ = self._inspect_docker_object("network", self.lease.network_name)
                if isinstance(remaining, dict) and remaining:
                    result["ok"] = False
                    result["error"] = "network_remove_failed"
                    result["network"]["removeStderr"] = (removed_network.stderr or "").strip()[-500:]
                    return result
            result["network"]["removed"] = True
        from ..snapshots import SnapshotError, SnapshotStore
        try:
            pruned = SnapshotStore(self).prune(keep=0)
        except SnapshotError as exc:
            result["ok"] = False
            result["error"] = exc.code
            return result
        if isinstance(pruned, dict) and pruned.get("ok") is False:
            result["ok"] = False
            result["error"] = str(pruned.get("error") or "snapshot_prune_failed")
            result["snapshots"] = pruned
            return result
        result["snapshots"] = pruned
        return result

    def _remove_legacy_container(
        self,
        container_id: str,
        expected_name: str,
        expected_volume: str,
    ) -> dict[str, Any]:
        container, _ = self._inspect_docker_object("container", container_id)
        if not container:
            return self._storage_error(
                "storage_legacy_attached",
                "legacy container inspection failed",
            )
        config = container.get("Config")
        labels = config.get("Labels") if isinstance(config, dict) else None
        mounts = container.get("Mounts")
        name = str(container.get("Name", "")).removeprefix("/")
        has_expected_mount = isinstance(mounts, list) and any(
            isinstance(mount, dict)
            and mount.get("Type") == "volume"
            and mount.get("Name") == expected_volume
            and mount.get("Destination") == "/data"
            for mount in mounts
        )
        foreign_owner = (
            isinstance(labels, dict)
            and labels.get("dev.xenoid.owner") == "xenoid"
            and labels.get("dev.xenoid.instance_id")
            not in (None, self.context.instance_id)
        )
        if (
            not expected_name
            or name != expected_name
            or not has_expected_mount
            or foreign_owner
        ):
            return self._storage_error(
                "storage_legacy_attached",
                "legacy container ownership cannot be proven",
            )
        return self._remove_container_safely(container, ownership="legacy-record")

    def create_owned_container(
        self,
        image_record: Optional[Mapping[str, Any]] = None,
        expected_data_uuid: Optional[str] = None,
        expected_rootfs_uuid: Optional[str] = None,
        *,
        adopt_stopped_only: bool = False,
    ) -> dict[str, Any]:
        """Create, but never start, exactly one owned runtime container."""
        self.ensure_instance_lease()
        existing, error = self._owned_container_record()
        if existing is not None:
            existing_id = str(existing.get("Id") or "")
            existing_state = existing.get("State")
            stopped = (
                isinstance(existing_state, Mapping)
                and existing_state.get("Running") is False
            )
            if (
                self._container_matches_lease(existing)
                and (not adopt_stopped_only or stopped)
            ):
                return {
                    "ok": True,
                    "alreadyCreated": True,
                    "containerId": existing_id,
                }
            return {
                "ok": False,
                "error": "convergence_state_conflict",
                "message": "an owned third-state container already exists",
                "containerId": existing_id or None,
            }
        if error != "instance container does not exist":
            return {"ok": False, "error": "resource_conflict", "message": error}
        try:
            selected = self._select_convergence_image(image_record)
            storage = _pkg().StorageStateStore(self.context, self.lease).load()
        except (InstanceError, StorageError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "runtime_image_record_invalid"),
                "message": str(exc),
            }
        data_uuid, rootfs_uuid = self._committed_storage_uuids(storage)
        if data_uuid is None:
            return self._storage_error(
                "storage_not_initialized",
                "committed storage is required before container creation",
            )
        if (
            expected_data_uuid is not None
            and expected_data_uuid != data_uuid
            or expected_rootfs_uuid is not None
            and expected_rootfs_uuid != rootfs_uuid
        ):
            return self._storage_error(
                "storage_identity_mismatch",
                "container creation storage differs from the journal",
            )
        network = self.ensure_network()
        if network.get("ok") is not True:
            return {"ok": False, "error": "resource_conflict", "network": network}
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        if not isinstance(volume, dict) or not self._volume_matches_lease(volume):
            return self._storage_error(
                "resource_conflict",
                "instance data volume identity is invalid",
            )
        binder = self.ensure_binder()
        if binder.get("ok") is not True:
            return {"ok": False, "error": "binder_setup_failed", "binder": binder}
        cleanup = self.proxy_cleanup()
        if cleanup.get("ok") is not True:
            return {
                "ok": False,
                "error": "proxy_cleanup_failed",
                "proxyCleanup": cleanup,
            }
        boot_seed = self._seed_boot_identity_into_image()
        if boot_seed.get("ok") is not True:
            return {
                "ok": False,
                "error": str(
                    boot_seed.get("error")
                    or "device_boot_seed_failed"
                ),
            }
        self._new_runtime_scope_nonce()
        command = self.docker_create_command()
        if not any("/dev/binder" in item for item in command):
            return {
                "ok": False,
                "error": "binder_setup_failed",
                "message": "verified binder mounts are unavailable",
            }
        created = _pkg().run(command, timeout=120, env=self.docker_env())
        if created.returncode != 0:
            return {
                "ok": False,
                "error": "container_create_failed",
                "returncode": created.returncode,
            }
        container, ownership_error = self._owned_container_record()
        if container is None:
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": ownership_error,
            }
        image_identity = self._container_effective_image_identity(container)
        if (
            image_identity.get("ok") is not True
            or not self._container_matches_lease(
                container,
                image_identity=image_identity,
            )
        ):
            return {
                "ok": False,
                "error": "container_contract_invalid",
                "containerId": container.get("Id"),
            }
        return {
            "ok": True,
            "created": True,
            "containerId": container["Id"],
            "imageId": selected["imageId"],
            "dataUuid": data_uuid,
            "rootfsUuid": rootfs_uuid,
            "proxyCleanup": cleanup,
            "bootSeed": {
                "seeded": not bool(boot_seed.get("skipped")),
            },
        }

    def start_owned_container(
        self,
        expected_container_id: Optional[str] = None,
        wait: bool = True,
        *,
        expected_image_id: Optional[str] = None,
        allow_journaled_spec_drift: bool = False,
        expected_image_input_sha256: Optional[str] = None,
        expected_image_boot_input_sha256: Optional[str] = None,
    ) -> dict[str, Any]:
        """Start one already-created container and establish bounded transports."""
        self.ensure_instance_lease()
        container, error = self._owned_container_record()
        if container is None:
            return {
                "ok": False,
                "error": "convergence_state_conflict",
                "message": error,
            }
        container_id = str(container.get("Id") or "")
        if (
            re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or expected_container_id is not None
            and container_id != expected_container_id
        ):
            return {
                "ok": False,
                "error": "convergence_state_conflict",
                "message": "owned container identity differs from the journal",
            }
        if allow_journaled_spec_drift and expected_container_id is None:
            return {
                "ok": False,
                "error": "convergence_state_conflict",
            }
        # Convergence v1 pins the exact container ID plus both image labels,
        # while regeneration also records the image ID. A Docker container ID
        # immutably binds its Image field, so either journal form is sufficient.
        image_id_pinned = expected_image_id is not None
        image_digests_pinned = (
            expected_image_input_sha256 is not None
            or expected_image_boot_input_sha256 is not None
        )
        selected_image_pinned = image_id_pinned or image_digests_pinned
        if (
            (selected_image_pinned and expected_container_id is None)
            or (
                image_id_pinned
                and (
                    not isinstance(expected_image_id, str)
                    or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id)
                    is None
                )
            )
            or (
                image_digests_pinned
                and (
                    not isinstance(expected_image_input_sha256, str)
                    or _SHA256_PATTERN.fullmatch(expected_image_input_sha256)
                    is None
                    or not isinstance(expected_image_boot_input_sha256, str)
                    or _SHA256_PATTERN.fullmatch(
                        expected_image_boot_input_sha256
                    )
                    is None
                )
            )
        ):
            return {
                "ok": False,
                "error": "convergence_state_conflict",
            }

        def matches_selected_contract(value: Mapping[str, Any]) -> bool:
            if allow_journaled_spec_drift:
                return True
            if not selected_image_pinned:
                return self._container_matches_lease(value)
            image_id = str(value.get("Image") or "")
            if image_id_pinned and image_id != expected_image_id:
                return False
            if not image_digests_pinned:
                return self._container_matches_lease(value)
            image, _ = self._inspect_docker_object("image", image_id)
            config = image.get("Config") if isinstance(image, Mapping) else None
            labels = config.get("Labels") if isinstance(config, Mapping) else None
            return bool(
                isinstance(labels, Mapping)
                and labels.get(_RUNTIME_SCHEMA_LABEL) == "1"
                and labels.get(_RUNTIME_INPUT_LABEL)
                == expected_image_input_sha256
                and labels.get(_RUNTIME_BOOT_INPUT_LABEL)
                == expected_image_boot_input_sha256
                and self._container_matches_lease(
                    value,
                    image_identity={"ok": True},
                )
            )
        if not matches_selected_contract(container):
            return {
                "ok": False,
                "error": "runtime_spec_mismatch",
                "containerId": container_id,
            }
        state = container.get("State")
        running = isinstance(state, Mapping) and state.get("Running") is True
        result: dict[str, Any] = {
            "ok": True,
            "containerId": container_id,
            "alreadyRunning": running,
        }
        if not running:
            quarantine = self.proxy_bootstrap_quarantine()
            result["proxyQuarantine"] = quarantine
            if quarantine.get("ok") is not True:
                return {
                    **result,
                    "ok": False,
                    "error": quarantine.get("code", "engine_unavailable"),
                }
            with self._shared_protection_engine_lock():
                fresh, fresh_error = self._owned_container_record()
                if fresh is None:
                    return {
                        **result,
                        "ok": False,
                        "error": "convergence_state_conflict",
                        "message": fresh_error,
                    }
                fresh_id = str(fresh.get("Id") or "")
                fresh_state = fresh.get("State")
                fresh_running = (
                    isinstance(fresh_state, Mapping)
                    and fresh_state.get("Running") is True
                )
                if (
                    fresh_id != container_id
                    or not matches_selected_contract(fresh)
                ):
                    return {
                        **result,
                        "ok": False,
                        "error": "convergence_state_conflict",
                    }
                protection = self.shared_protection_manager().status()
                result["sharedProtection"] = protection
                if (
                    protection.get("ok") is not True
                    or protection.get("maintenanceRequired") is True
                ):
                    return {
                        **result,
                        "ok": False,
                        "error": str(
                            protection.get("error")
                            or "shared_protection_not_ready"
                        ),
                    }
                if fresh_running:
                    running = True
                    result["alreadyRunning"] = True
                    scope = self.shared_protection_manager().register_runtime_scope_locked(
                        container_id,
                        release_pivot=False,
                    )
                    result["runtimeScope"] = scope
                    if scope.get("ok") is not True:
                        return {
                            **result,
                            "ok": False,
                            "error": str(
                                scope.get("error")
                                or "shared_protection_scope_register_failed"
                            ),
                        }
                else:
                    started = self._shared_protection_engine_shell(
                        "set -eu; command -v docker >/dev/null 2>&1; "
                        "docker start "
                        + shlex.quote(container_id)
                        + " >/dev/null",
                        timeout=60,
                    )
                    result["start"] = {
                        "ok": started.returncode == 0,
                        "returncode": started.returncode,
                        "stderr": started.stderr.strip()[-500:],
                    }
                    if started.returncode != 0:
                        return {
                            **result,
                            "ok": False,
                            "error": "container_start_failed",
                        }
                    scope = self.shared_protection_manager().register_runtime_scope_locked(
                        container_id,
                        release_pivot=True,
                    )
                    result["runtimeScope"] = scope
                    if scope.get("ok") is not True:
                        self._shared_protection_engine_shell(
                            "docker stop --time 5 "
                            + shlex.quote(container_id)
                            + " >/dev/null 2>&1 || true",
                            timeout=15,
                        )
                        return {
                            **result,
                            "ok": False,
                            "error": str(
                                scope.get("error")
                                or "shared_protection_scope_register_failed"
                            ),
                        }
        # zeroed per-net state while the staged statfs leaf persists; replay
        # it before any readiness verdict. The kmod rejects writes until
        # rmnet_data0 exists, which init creates asynchronously, so wait for
        # the marker first. Verified no-op for never-rotated instances.
        failed = self._republish_statfs_fsid_after_start(result)
        if failed is not None:
            return failed
        if not wait:
            return result
        deadline = _pkg().time.monotonic() + 300.0
        result["boot"] = self.docker_wait_boot(
            timeout_sec=max(1, int(deadline - _pkg().time.monotonic())),
        )
        if result["boot"].get("ok") is not True:
            return {**result, "ok": False, "error": "runtime_boot_timeout"}
        result["adbAuthorization"] = self.ensure_adb_authorized_key()
        if result["adbAuthorization"].get("ok") is not True:
            return {**result, "ok": False, "error": "adb_authorization_failed"}
        if self.lease.android_adb_port != 5555:
            result["adbPort"] = self.switch_adbd_port_via_docker()
            if result["adbPort"].get("ok") is not True:
                return {**result, "ok": False, "error": "adb_port_failed"}
        if not running:
            result["adbDisconnectStale"] = self.adb_disconnect()
        result["adbConnect"] = self.adb_connect()
        result["adbWait"] = self.adb_wait(
            timeout_sec=max(
                1,
                min(90, int(deadline - _pkg().time.monotonic())),
            )
        )
        if result["adbWait"].get("ok") is not True:
            return {**result, "ok": False, "error": "adb_wait_timeout"}
        result["daemonForward"] = self.forward_daemon_port(
            timeout=max(1.0, min(30.0, deadline - _pkg().time.monotonic())),
        )
        if result["daemonForward"].get("ok") is not True:
            return {**result, "ok": False, "error": "daemon_forward_failed"}
        try:
            storage_state = _pkg().StorageStateStore(self.context, self.lease).load()
        except StorageError:
            storage_state = None
        if isinstance(storage_state, Mapping) and storage_state.get("state") == "committed":
            # A committed runtime already owns the daemon app: starting the
            # container must also establish the bounded daemon transport before
            # later phases observe daemon-owned state (storage sentinel, gates).
            result["daemonTransport"] = self.wait_daemon_transport(
                max(1.0, min(120.0, deadline - _pkg().time.monotonic())),
                allow_activity_launch=False,
            )
            if result["daemonTransport"].get("ok") is not True:
                return {
                    **result,
                    "ok": False,
                    "error": str(
                        result["daemonTransport"].get("error")
                        or "daemon_transport_timeout"
                    ),
                }
        return result

    def ensure_regeneration_runtime(
        self,
        expected_container_id: str,
        expected_container_epoch: str,
        expected_image_id: str,
        expected_image_input_sha256: str,
        expected_image_boot_input_sha256: str,
    ) -> dict[str, Any]:
        """Start and verify the exact runtime pinned by a regeneration journal."""
        if (
            re.fullmatch(r"[0-9a-f]{64}", expected_container_id) is None
            or _SHA256_PATTERN.fullmatch(expected_container_epoch) is None
            or _pkg().container_epoch(expected_container_id) != expected_container_epoch
        ):
            return {"ok": False, "error": "device_regeneration_container_changed"}
        started = self.start_owned_container(
            expected_container_id,
            wait=True,
            expected_image_id=expected_image_id,
            expected_image_input_sha256=expected_image_input_sha256,
            expected_image_boot_input_sha256=expected_image_boot_input_sha256,
        )
        if started.get("ok") is not True:
            return {
                **started,
                "ok": False,
                "error": str(
                    started.get("error")
                    or "device_regeneration_runtime_unavailable"
                ),
            }
        container, _ = self._owned_container_record()
        state = container.get("State") if isinstance(container, Mapping) else None
        if (
            not isinstance(container, Mapping)
            or container.get("Id") != expected_container_id
            or not isinstance(state, Mapping)
            or state.get("Running") is not True
        ):
            return {"ok": False, "error": "device_regeneration_container_changed"}
        identity = _pkg().DeviceIdentityStore(self.context).load()
        candidates = (
            identity.get("active") if isinstance(identity, Mapping) else None,
            identity.get("pending") if isinstance(identity, Mapping) else None,
        )
        present = [candidate for candidate in candidates if isinstance(candidate, Mapping)]
        if not present or any(
            candidate.get("containerEpoch") != expected_container_epoch
            for candidate in present
        ):
            return {"ok": False, "error": "device_regeneration_container_changed"}
        return {
            "ok": True,
            "containerId": expected_container_id,
            "containerEpoch": expected_container_epoch,
            "imageId": expected_image_id,
            "imageInputSha256": expected_image_input_sha256,
            "imageBootInputSha256": expected_image_boot_input_sha256,
            "started": started.get("alreadyRunning") is not True,
            "statfsFsid": started.get("statfsFsid"),
        }

    def _republish_statfs_fsid_after_start(
        self,
        result: dict[str, Any],
    ) -> Optional[dict[str, Any]]:
        """Replay the staged statfs f_fsid into the container's fresh netns.

        Returns ``None`` on success (``result`` annotated) or the failure
        result to return. Never-rotated instances (leaf absent or zero)
        short-circuit without waiting on the network interface. The kernel
        parameter rejects writes until init's cellular watch service creates
        ``rmnet_data0``, which happens asynchronously after ``docker start``,
        so the marker is awaited with a bounded deadline before publishing.
        """
        # ``docker start`` returns once /xenoid-init runs; the ext4 data
        # image pivots onto /data asynchronously. Never classify the staged
        # leaf against the pre-pivot outer /data: wait for the real mount
        # first, then read the leaf.
        pivot_deadline = _pkg().time.monotonic() + 60.0
        while True:
            pivoted = self.docker_exec(
                ["sh", "-c", "grep -q ' /data ' /proc/mounts"],
                timeout=5,
            )
            if pivoted.get("ok") is True:
                break
            if _pkg().time.monotonic() >= pivot_deadline:
                result["statfsFsid"] = {
                    "ok": False,
                    "code": "statfs_fsid_runtime_not_running",
                    "error": "statfs_fsid_runtime_not_running",
                    "published": False,
                }
                return {
                    **result,
                    "ok": False,
                    "error": "statfs_fsid_runtime_not_running",
                }
            _pkg().time.sleep(0.5)
        protection = self.shared_protection_manager()
        if "runtimeScope" not in result and isinstance(result.get("containerId"), str):
            scope = protection.ensure_runtime_scope(str(result["containerId"]))
            result["runtimeScope"] = scope
            if scope.get("ok") is not True:
                return {
                    **result,
                    "ok": False,
                    "error": str(
                        scope.get("error")
                        or "shared_protection_scope_register_failed"
                    ),
                }
        status = protection.statfs_fsid_status()
        # Gate on leaf validity only: a malformed nonempty leaf fails closed,
        # while a kernel-value hiccup must not block a never-rotated start.
        if status.get("stagedValid") is not True:
            code = str(status.get("error") or "statfs_fsid_unavailable")
            result["statfsFsid"] = status
            return {**result, "ok": False, "error": code}
        staged = status.get("staged")
        if not isinstance(staged, str) or int(staged, 16) == 0:
            result["statfsFsid"] = {
                "ok": True,
                "published": False,
                "reason": "absent" if staged is None else "zero",
            }
            return None
        marker_deadline = _pkg().time.monotonic() + 60.0
        while True:
            marker = self.docker_exec(
                ["sh", "-c", "test -e /sys/class/net/rmnet_data0"],
                timeout=5,
            )
            if marker.get("ok") is True:
                break
            if _pkg().time.monotonic() >= marker_deadline:
                result["statfsFsid"] = {
                    "ok": False,
                    "code": "statfs_fsid_runtime_not_running",
                    "error": "statfs_fsid_runtime_not_running",
                    "published": False,
                }
                return {
                    **result,
                    "ok": False,
                    "error": "statfs_fsid_runtime_not_running",
                }
            _pkg().time.sleep(0.5)
        republished = protection.republish_statfs_fsid()
        result["statfsFsid"] = republished
        if republished.get("ok") is not True:
            return {
                **result,
                "ok": False,
                "error": str(
                    republished.get("error") or "statfs_fsid_publish_failed"
                ),
            }
        return None

    def stage_drm_identity(self, device_unique_id: str) -> dict[str, Any]:
        """Atomically stage the synthetic Widevine ID leaf and property."""
        if re.fullmatch(r"[0-9a-f]{32}", device_unique_id) is None:
            return {"ok": False, "error": "drm_identity_invalid"}
        return self.docker_exec(
            [
                "sh",
                "-c",
                "set -eu; d=/data/local/tmp/xenoid-profile; "
                "f=$d/drm_device_unique_id; t=$d/.drm_device_unique_id.new; "
                "mkdir -p \"$d\"; umask 077; rm -f -- \"$t\"; "
                "printf '%s\\n' "
                + device_unique_id
                + " > \"$t\"; chown 0:0 \"$t\"; chmod 0644 \"$t\"; sync; "
                "mv -f \"$t\" \"$f\"; sync; setprop persist.xenoid.drm.id "
                + device_unique_id,
            ],
            timeout=15,
        )

    def ensure_drm_identity(self) -> dict[str, Any]:
        """Seed the synthetic Widevine ID on instances that have none.

        The leaf in the data image is the durable store: once seeded it
        survives container restarts, and regeneration rotates from it. A
        missing or malformed leaf means the instance never got an ID, which
        would report ``Widevine unsupported`` to any collector while stock
        raven always exposes one.
        """
        read = self.docker_exec(
            [
                "sh",
                "-c",
                "cat /data/local/tmp/xenoid-profile/drm_device_unique_id "
                "2>/dev/null || true",
            ],
            timeout=10,
        )
        if read.get("ok") is not True:
            return {"ok": False, "error": "drm_identity_unavailable"}
        value = str(read.get("stdout") or "").strip()
        if re.fullmatch(r"[0-9a-f]{32}", value) is not None:
            # The persistent property survives in the data image; re-staging
            # is idempotent and covers a wiped property area.
            staged = self.stage_drm_identity(value)
            if staged.get("ok") is not True:
                return {"ok": False, "error": "drm_identity_stage_failed"}
            return {"ok": True, "seeded": False}
        staged = self.stage_drm_identity(secrets.token_hex(16))
        if staged.get("ok") is not True:
            return {"ok": False, "error": "drm_identity_stage_failed"}
        return {"ok": True, "seeded": True}

    def start_seed_runtime(
        self,
        image_record: Mapping[str, Any],
        boot_seed_target: Mapping[str, Any],
        *,
        expected_data_uuid: Optional[str] = None,
        operation_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create/start the one explicit fresh-data seed runtime."""
        try:
            from ..location import DEFAULT_COUNTRY, LocationError, LocationStateStore

            location_store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
            location_state, _ = location_store.ensure(
                self.context.instance_id,
                DEFAULT_COUNTRY,
            )
            if location_state.get("pending") is None:
                location_store.set_desired(str(location_state["desiredCountry"]))
        except LocationError as exc:
            return {"ok": False, "error": exc.code}
        try:
            google_spec = self.google_runtime_spec(
                "fresh-storage-binding",
                require_assets=True,
            )
            if google_spec is not None:
                google_preflight = self._google_binding_preflight(google_spec)
                self._begin_google_binding(google_spec, google_preflight)
        except (GoogleServicesError, StorageError) as exc:
            return {
                "ok": False,
                "error": getattr(
                    exc,
                    "code",
                    "google_services_runtime_not_ready",
                ),
            }
        storage = self.converge_storage(
            boot_seed_target=boot_seed_target,
        )
        if storage.get("ok") is not True:
            return storage
        created = self.create_owned_container(
            image_record=image_record,
            expected_data_uuid=str(boot_seed_target.get("dataUuid") or "") or None,
            expected_rootfs_uuid=str(boot_seed_target.get("rootfsUuid") or "") or None,
            adopt_stopped_only=True,
        )
        if created.get("ok") is not True:
            return created
        quarantined = self.quarantine_proxy_for_lifecycle(
            expected_data_uuid,
            operation_id,
        )
        if quarantined.get("ok") is not True:
            return quarantined
        started = self.start_owned_container(
            expected_container_id=str(created.get("containerId") or ""),
            wait=True,
        )
        return {
            **started,
            "seed": True,
            "bootSeedTarget": dict(boot_seed_target),
            "dataUuid": storage.get("dataUuid"),
            "rootfsUuid": storage.get("rootfsUuid"),
        }

    def initialize_seed_runtime(
        self,
        expected_container_id: str,
        boot_seed_target: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Quiesce the seed runtime and apply its fixed offline boot identity."""
        prepared_location = self._prepare_location_for_replacement(
            expected_container_id,
        )
        if prepared_location.get("ok") is not True:
            return prepared_location
        quiesced = self.quiesce_owned_container(expected_container_id)
        if quiesced.get("ok") is not True:
            return quiesced
        boot_id = boot_seed_target.get("bootId")
        if isinstance(boot_id, str):
            seeded = self._run_boot_identity_seed(boot_id)
        else:
            seeded = self._seed_boot_identity_into_image()
        if seeded.get("ok") is not True:
            return seeded
        return {
            "ok": True,
            "containerId": expected_container_id,
            "seeded": not bool(seeded.get("skipped")),
            "seed": seeded,
            "location": prepared_location,
        }

    def start(
        self,
        dry_run: bool = False,
        wait: bool = True,
        install_daemon_apk: Optional[str] = None,
        start_colima: bool = False,
        adb_root: bool = True,
        skip_preflight: bool = False,
        recreate: bool = False,
        defer_proxy: bool = False,
    ) -> dict[str, Any]:
        """Explicit low-level runtime control.

        Production convergence uses the specific methods above.  This method
        retains the intentional ``start --recreate`` development control but
        never builds artifacts/images, reloads protection, deploys an implicit
        component set, or performs aggregate acceptance.
        """
        self.ensure_instance_lease()
        plan: dict[str, Any] = {
            "backend": self.cfg.backend,
            "adbTarget": self.adb_target,
            "daemonPort": self.lease.host_daemon_port,
            "recreate": bool(recreate),
            "convergence": False,
        }
        if not dry_run and _pkg().RegenerationJournal(self.context).pending():
            return {
                "ok": False,
                "error": "device_regeneration_pending",
                "message": "device regeneration must resume through convergence",
                "plan": plan,
            }
        if not dry_run:
            from ..convergence import ConvergenceError, ConvergenceJournal

            try:
                convergence_pending = (
                    ConvergenceJournal(
                        self.context.state_root,
                        instance_id=self.context.instance_id,
                    ).load()
                    is not None
                )
            except ConvergenceError:
                # An invalid or unreadable journal is unresolved mutation
                # state: fail closed instead of replacing resources that the
                # retained journal pins.
                convergence_pending = True
            if convergence_pending:
                return {
                    "ok": False,
                    "error": "convergence_pending",
                    "message": "a convergence journal is pending; resume it with ./xenoid up before low-level start",
                    "plan": plan,
                }
        if not dry_run:
            from ..snapshots import SnapshotError, SnapshotStore
            try:
                SnapshotStore(self).assert_runtime_mutation_allowed(self)
            except SnapshotError as exc:
                return {"ok": False, "error": exc.code, "plan": plan}
        try:
            selected_image = self.selected_runtime_image()
            plan["runtimeImage"] = selected_image
            plan["effectiveImage"] = selected_image["derivedTag"]
            plan["dockerCommand"] = self.docker_create_command()
        except (
            GoogleServicesError,
            InstanceError,
            OSError,
            RuntimeError,
            ValueError,
        ) as exc:
            return {
                "ok": False,
                "dry_run": bool(dry_run),
                "error": getattr(exc, "code", "runtime_image_required"),
                "message": str(exc),
                "plan": plan,
            }
        if dry_run:
            return {"ok": True, "dry_run": True, "plan": plan}
        if _pkg().which("docker") is None:
            return {"ok": False, "error": "docker not found", "plan": plan}
        endpoint = self.docker_endpoint_host()
        if endpoint.startswith("tcp://"):
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "remote Docker contexts must use ssh://",
                "plan": plan,
            }
        if start_colima and self.should_use_colima():
            if _pkg().which("colima") is None:
                return {"ok": False, "error": "colima not found", "plan": plan}
            colima = _pkg().run(self.colima_start_command(), timeout=600)
            plan["colima"] = {
                "ok": colima.returncode == 0,
                "returncode": colima.returncode,
                "stderr": colima.stderr.strip()[-500:],
            }
            if colima.returncode != 0:
                return {"ok": False, "error": "colima_start_failed", "plan": plan}
        if not skip_preflight:
            preflight = self.runtime_preflight()
            plan["preflight"] = preflight
            if preflight.get("ok") is not True:
                return {
                    "ok": False,
                    "error": "runtime_preflight_failed",
                    "plan": plan,
                }
        container, lookup_error = self._owned_container_record()
        if container is None and lookup_error != "instance container does not exist":
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": lookup_error,
                "plan": plan,
            }
        if container is not None and recreate:
            removal = self.remove_owned_container_for_recreate(
                expected_container_id=str(container.get("Id") or ""),
            )
            plan["containerRecreate"] = removal
            if removal.get("ok") is not True:
                return {
                    "ok": False,
                    "error": removal.get("error", "container_remove_failed"),
                    "plan": plan,
                }
            container = None
        elif container is not None and not self._container_matches_lease(container):
            return {
                "ok": False,
                "error": "runtime_spec_mismatch",
                "message": "owned container requires explicit recreation",
                "plan": plan,
            }
        if container is None:
            storage = self.converge_storage()
            plan["storage"] = storage
            if storage.get("ok") is not True:
                return {
                    "ok": False,
                    "error": storage.get("error", "storage_convergence_failed"),
                    "plan": plan,
                }
            created = self.create_owned_container(
                image_record=selected_image,
                expected_data_uuid=storage.get("dataUuid"),
                expected_rootfs_uuid=storage.get("rootfsUuid"),
            )
            plan["containerCreate"] = created
            if created.get("ok") is not True:
                return {
                    "ok": False,
                    "error": created.get("error", "container_create_failed"),
                    "plan": plan,
                }
            container_id = str(created.get("containerId") or "")
        else:
            container_id = str(container.get("Id") or "")
        started = self.start_owned_container(
            expected_container_id=container_id,
            wait=wait,
        )
        result: dict[str, Any] = {**started, "plan": plan}
        if started.get("ok") is not True:
            return result
        if wait and adb_root:
            result["adbRoot"] = self.enable_adb_root()
            if result["adbRoot"].get("ok") is not True:
                return {**result, "ok": False, "error": "adb_root_failed"}
        if install_daemon_apk is not None:
            result["daemonInstall"] = self.install_daemon(install_daemon_apk)
            if result["daemonInstall"].get("ok") is not True:
                return {**result, "ok": False, "error": "daemon_install_failed"}
            result["daemonBootstrap"] = self.reconcile_control_plane()
            if result["daemonBootstrap"].get("ok") is not True:
                return {**result, "ok": False, "error": "daemon_bootstrap_failed"}
        result["deferProxy"] = bool(defer_proxy)
        result["ready"] = bool(result.get("ok"))
        return result

    def stop(self) -> dict[str, Any]:
        """Quarantine and stop the owned runtime without deleting its identity."""
        self.ensure_instance_lease()
        if _pkg().which("docker") is None:
            return {"ok": False, "error": "docker not found"}
        container, error = self._owned_container_record()
        if container is None:
            if error != "instance container does not exist":
                return {"ok": False, "error": "resource_conflict", "message": error}
            try:
                cleanup = self.proxy_cleanup()
            except InstanceError as exc:
                cleanup = self._proxy_failure(exc.code)
            except Exception:
                cleanup = self._proxy_failure("engine_unavailable")
            if cleanup.get("ok") is not True:
                return {
                    "ok": False,
                    "alreadyStopped": True,
                    "containerId": None,
                    "preserved": True,
                    "proxyCleanup": cleanup,
                    "error": "proxy_cleanup_failed",
                }
            try:
                tunnel_cleanup = self.close_adb_tunnel()
            except InstanceError as exc:
                return {
                    "ok": False,
                    "alreadyStopped": True,
                    "containerId": None,
                    "preserved": True,
                    "proxyCleanup": cleanup,
                    "error": exc.code,
                    "message": str(exc),
                }
            return {
                "ok": True,
                "alreadyStopped": True,
                "containerId": None,
                "preserved": True,
                "proxyCleanup": cleanup,
                **(
                    {"adbTunnelCleanup": tunnel_cleanup}
                    if tunnel_cleanup.get("present")
                    else {}
                ),
            }
        return self._quiesce_container_safely(container)

    def runtime_logs(self, out_dir: Optional[str] = None) -> dict[str, Any]:
        out = self._instance_output_path(out_dir, "logs")
        out.mkdir(parents=True, exist_ok=True)
        result: dict[str, Any] = {"ok": True, "outDir": str(out), "files": {}}
        if _pkg().which("docker") is not None:
            container, error = self._owned_container_record()
            if container is None:
                return {"ok": False, "error": "resource_conflict", "message": error}
            logs = _pkg().run(
                [*self.docker_base_cmd(), "logs", container["Id"]],
                env=self.docker_env(),
            )
            p = out / "docker.log"; p.write_text((logs.stdout or "") + (logs.stderr or "")); result["files"]["docker"] = str(p)
            inspect = _pkg().run(
                [*self.docker_base_cmd(), "inspect", container["Id"]],
                env=self.docker_env(),
            )
            p = out / "docker-inspect.json"; p.write_text(inspect.stdout or inspect.stderr or ""); result["files"]["dockerInspect"] = str(p)
        else:
            result["docker"] = "not found"
        if _pkg().which("adb") is not None:
            props = self.adb(["shell", "getprop"]); p = out / "getprop.txt"; p.write_text(props.get("stdout", "") + props.get("stderr", "")); result["files"]["getprop"] = str(p)
            logcat = self.adb(["logcat", "-d", "-t", "1000"]); p = out / "logcat.txt"; p.write_text(logcat.get("stdout", "") + logcat.get("stderr", "")); result["files"]["logcat"] = str(p)
        else:
            result["adb"] = "not found"
        return result

    def view(self) -> dict[str, Any]:
        scrcpy = _pkg().which("scrcpy")
        if scrcpy is None:
            fix = (
                "brew install scrcpy"
                if _pkg().sys.platform == "darwin"
                else "install scrcpy via your package manager or use './xenoid console'"
            )
            return {"ok": False, "error": "scrcpy not found", "fix": fix}
        owned, error = self._owned_container()
        if not owned:
            return {"ok": False, "error": "resource_conflict", "message": error}
        try:
            self.ensure_adb_tunnel()
        except InstanceError as exc:
            return {"ok": False, "error": exc.code, "message": str(exc)}
        proc = _pkg().run([scrcpy, "-s", self.adb_target, "--video-codec=h264", "--max-size=1440"], capture=True)
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
