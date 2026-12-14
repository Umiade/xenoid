# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import json
import re
import shlex
from typing import Any, Mapping, Optional

from ..config import InstanceError
from ..google_services import (
    GOOGLE_LABEL_DATA_COMPAT,
    GOOGLE_LABEL_PROVIDER,
    GOOGLE_LABEL_RELEASE,
    GOOGLE_LABEL_SPEC,
    PROVIDER_NONE,
)

from ._constants import (
    Check,
    _RUNTIME_BASE_IMAGE_LABEL,
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _pkg,
)


class EngineMixin:
    def doctor(self) -> list[Check]:
        info = _pkg().host_info()
        checks = [
            Check("host", True, f"{info['system']} {info['machine']} / Python {info['python']}"),
            Check("docker", _pkg().which("docker") is not None, _pkg().which("docker") or "not found", "brew install docker" if info["system"] == "Darwin" else "install docker/podman compatible Docker CLI"),
            Check("adb", _pkg().which("adb") is not None, _pkg().which("adb") or "not found", "brew install android-platform-tools" if info["system"] == "Darwin" else "install android-tools-adb"),
            Check("scrcpy", _pkg().which("scrcpy") is not None, _pkg().which("scrcpy") or "not found", "brew install scrcpy" if info["system"] == "Darwin" else "install scrcpy"),
        ]
        if info["system"] == "Darwin":
            if self.should_use_colima():
                checks.insert(2, Check("colima", _pkg().which("colima") is not None, _pkg().which("colima") or "not found", "brew install colima"))
            if info["machine"] not in {"arm64", "aarch64"}:
                checks.append(Check("apple-silicon", False, f"machine={info['machine']}", "Use an Apple Silicon Mac"))
        elif info["system"] == "Linux" and info["machine"] not in {"arm64", "aarch64"}:
            checks.append(Check("linux-arm", False, f"machine={info['machine']}", "Use a Linux ARM host"))
        checks.append(Check("backend", True, self.cfg.backend))
        if self.cfg.google_services_provider != PROVIDER_NONE:
            for command in ("keytool", "jarsigner", "aapt2", "apksigner"):
                resolved = _pkg().which(command)
                checks.append(
                    Check(
                        f"google-{command}",
                        resolved is not None,
                        resolved or "not found",
                        "run ./xenoid install-runtime",
                    )
                )
        return checks

    def colima_memory_gb(self) -> int:
        configured = _pkg().os.environ.get("XENOID_COLIMA_MEMORY_GB")
        if configured is not None:
            try:
                value = int(configured, 10)
            except ValueError:
                raise InstanceError("resource_conflict", "XENOID_COLIMA_MEMORY_GB must be an integer") from None
            if not 8 <= value <= 256:
                raise InstanceError("resource_conflict", "XENOID_COLIMA_MEMORY_GB must be between 8 and 256")
            return value
        total = 0
        if _pkg().sys.platform == "darwin":
            result = _pkg().subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode == 0:
                try:
                    total = int(result.stdout.strip(), 10) // (1024 ** 3)
                except ValueError:
                    total = 0
        else:
            try:
                match = re.search(r"^MemTotal:\s+([0-9]+)\s+kB$", Path("/proc/meminfo").read_text(), re.MULTILINE)
                total = int(match[1]) // (1024 ** 2) if match else 0
            except (OSError, ValueError):
                total = 0
        return 12 if total >= 24 else 8

    def colima_start_command(self) -> list[str]:
        command = ["colima", "start"]
        profile = self._colima_profile_for_context(self.effective_docker_context())
        if profile is not None:
            command.extend(["--profile", profile])
        return [
            *command,
            "--arch", "aarch64", "--vm-type", "vz",
            "--memory", str(self.colima_memory_gb()), "--cpu", "8", "--disk", "120",
        ]

    def engine_reachable(self) -> bool:
        """True when the configured Docker engine answers a bounded probe."""
        if _pkg().which("docker") is None:
            return False
        proc = _pkg().run(
            [*self.docker_base_cmd(), "version", "--format", "{{.Server.Version}}"],
            timeout=20,
            env=self.docker_env(),
        )
        return proc.returncode == 0

    def ensure_engine_started(self) -> dict[str, Any]:
        """Start a stopped local engine so `up` converges instead of failing.

        Starts only what install-runtime/init already installed: the existing
        Colima VM on macOS or the local docker service on Linux. Remote
        engines (ssh:// / tcp://) and first-time installation are never
        attempted here.
        """
        if self.engine_reachable():
            return {"ok": True, "started": False}
        if self._docker_host_is_remote():
            return {
                "ok": False,
                "error": "engine_unavailable",
                "message": "remote Docker engine is unreachable; start it on its host",
            }
        if self.should_use_colima():
            if _pkg().which("colima") is None:
                return {
                    "ok": False,
                    "error": "engine_unavailable",
                    "message": "colima not found; run ./xenoid install-runtime",
                }
            started = _pkg().run(self.colima_start_command(), timeout=600)
            if started.returncode != 0:
                return {
                    "ok": False,
                    "error": "colima_start_failed",
                    "message": started.stderr.strip()[-500:],
                }
        elif _pkg().host_info()["system"] == "Linux":
            commands = (
                ["systemctl", "--user", "start", "docker"],
                ["sudo", "-n", "systemctl", "start", "docker"],
            )
            started_ok = any(
                _pkg().which(cmd[0]) is not None and _pkg().run(cmd, timeout=120).returncode == 0
                for cmd in commands
            )
            if not started_ok:
                return {
                    "ok": False,
                    "error": "engine_unavailable",
                    "message": "local docker service is not running; start it (sudo systemctl start docker)",
                }
        else:
            return {"ok": False, "error": "engine_unavailable"}
        deadline = _pkg().time.monotonic() + 60.0
        backoff = 0.25
        while _pkg().time.monotonic() < deadline:
            if self.engine_reachable():
                return {"ok": True, "started": True}
            _pkg().time.sleep(min(backoff, max(0.05, deadline - _pkg().time.monotonic())))
            backoff = min(1.0, backoff * 2.0)
        return {"ok": False, "error": "engine_start_timeout"}

    def docker_endpoint_host(self) -> str:
        """Return the Docker engine Host endpoint for cfg.docker_context, if any."""
        ctx = (self.cfg.docker_context or "").strip()
        if not ctx:
            return ""
        docker = _pkg().which("docker") or "docker"
        raw = bytearray()
        timeout = _pkg().bounded_timeout(15.0) or 15.0
        proc = _pkg().run_bounded(
            [docker, "context", "inspect", ctx, "--format", "{{.Endpoints.docker.Host}}"],
            cwd=self.context.project_root,
            deadline=_pkg().time.monotonic() + max(0.001, timeout),
            project_root=self.context.project_root,
            stdout_consumer=lambda chunk: raw.extend(chunk) if len(raw) + len(chunk) <= 4096 else None,
        )
        if not proc.ok:
            return ""
        return raw.decode("utf-8", errors="replace").strip()

    def _docker_host_is_remote(self) -> bool:
        host = self.docker_endpoint_host()
        return host.startswith("ssh://") or host.startswith("tcp://")

    def remote_docker_ssh_cmd(self) -> Optional[list[str]]:
        """SSH argv prefix to the docker engine host when context uses ssh://."""
        host = self.docker_endpoint_host()
        if not host.startswith("ssh://"):
            return None
        from urllib.parse import urlparse

        parsed = urlparse(host)
        target = parsed.hostname or ""
        if not target:
            return None
        if parsed.username:
            target = f"{parsed.username}@{target}"
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
        if parsed.port:
            cmd.extend(["-p", str(parsed.port)])
        cmd.append(target)
        return cmd

    def _binder_probe_command(self) -> Optional[list[str]]:
        """Command that prints binderfs|legacy|none on the docker engine host."""
        probe = (
            "test -e /dev/binderfs/binder-control && echo binderfs || "
            "(test -e /dev/binder && echo legacy) || echo none"
        )
        if self.should_use_colima():
            return self._colima_ssh_command("sh", "-c", probe)
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            return [*ssh_cmd, shlex.join(["sh", "-c", probe])]
        return None

    def binder_volume_args(self) -> list[str]:
        """Host-side binder device mounts for the redroid container.

        Prefer binderfs (verified path on Ubuntu kernels ≥5.x via
        linux-modules-extra). Fall back to legacy nodes when a kernel exposes
        /dev/binder directly (older devbox path). Probe the Docker engine host
        (local Colima VM or remote context SSH), not the macOS client filesystem.
        """
        probe_cmd = self._binder_probe_command()
        if probe_cmd is not None:
            probe = _pkg().run(probe_cmd, env=self.docker_env())
            out = (probe.stdout or "").strip()
            if "binderfs" in out:
                return ["-v", "/dev/binderfs:/dev/binderfs"]
            if "legacy" in out:
                return ["-v", "/dev/binder:/dev/binder", "-v", "/dev/hwbinder:/dev/hwbinder", "-v", "/dev/vndbinder:/dev/vndbinder"]
            return []
        if Path("/dev/binderfs/binder-control").exists():
            return ["-v", "/dev/binderfs:/dev/binderfs"]
        if Path("/dev/binder").exists():
            return ["-v", "/dev/binder:/dev/binder", "-v", "/dev/hwbinder:/dev/hwbinder", "-v", "/dev/vndbinder:/dev/vndbinder"]
        return []

    def _binder_setup_shell(self) -> str:
        # Guard against redroid-doc#932 where privileged Android init clears host
        # /proc/sys/kernel/modprobe to empty string, breaking host module autoloading.
        return (
            "set -e; "
            "if [ -e /proc/sys/kernel/modprobe ] && [ -z \"$(cat /proc/sys/kernel/modprobe 2>/dev/null)\" ]; then "
            "echo /sbin/modprobe | sudo tee /proc/sys/kernel/modprobe >/dev/null 2>&1 || true; "
            "fi; "
            "if ! sudo modprobe binder_linux 2>/dev/null; then "
            "sudo apt-get update -qq && sudo apt-get install -y -qq linux-modules-extra-$(uname -r) && sudo modprobe binder_linux; "
            "fi; "
            "sudo mkdir -p /dev/binderfs; "
            "mountpoint -q /dev/binderfs || sudo mount -t binder binder /dev/binderfs; "
            "test -e /dev/binderfs/binder-control && echo BINDER_READY"
        )

    def ensure_binder(self) -> dict[str, Any]:
        """Idempotently ensure binder support on the docker engine host.

        Local Colima: modprobe/mount via `colima ssh`. Remote docker context
        (ssh://): same setup over SSH to the engine host. Native Linux: delegate
        to scripts/setup-linux-binderfs.sh.
        """
        script = self._binder_setup_shell()
        if self.should_use_colima():
            if _pkg().which("colima") is None:
                return {"ok": False, "error": "colima not found"}
            proc = _pkg().run(self._colima_ssh_command("sh", "-c", script), timeout=600, env=self.docker_env())
            ok = proc.returncode == 0 and "BINDER_READY" in (proc.stdout or "")
            return {"ok": ok, "backend": "colima", "returncode": proc.returncode, "stdout": proc.stdout.strip()[-800:], "stderr": proc.stderr.strip()[-800:]}
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            proc = _pkg().run([*ssh_cmd, shlex.join(["sh", "-c", script])], timeout=600, env=self.docker_env())
            ok = proc.returncode == 0 and "BINDER_READY" in (proc.stdout or "")
            return {"ok": ok, "backend": "remote-ssh", "ssh": ssh_cmd[-1], "returncode": proc.returncode, "stdout": proc.stdout.strip()[-800:], "stderr": proc.stderr.strip()[-800:]}
        if _pkg().host_info()["system"] == "Linux":
            script_path = self.context.project_root / "scripts" / "setup-linux-binderfs.sh"
            proc = _pkg().run(["bash", str(script_path)], timeout=600, env=self.docker_env())
            return {"ok": proc.returncode == 0, "backend": "linux", "returncode": proc.returncode, "stdout": proc.stdout.strip()[-800:], "stderr": proc.stderr.strip()[-800:]}
        return {"ok": True, "skipped": True, "reason": "no binder action for this backend"}

    def should_use_colima(self) -> bool:
        """True only for local Colima (colima-docker / default macOS local).

        Never when backend=linux-docker, or when docker_context points at a
        remote engine (ssh:// or tcp://).
        """
        if self.cfg.backend == "linux-docker":
            return False
        if self._docker_host_is_remote():
            return False
        if self.cfg.backend in {"colima-docker", "macos-colima"}:
            return True
        # Default macOS local path when no remote docker_context is configured.
        return _pkg().host_info()["system"] == "Darwin" and not (self.cfg.docker_context or "").strip()

    @staticmethod
    def _colima_profile_for_context(context: str) -> Optional[str]:
        if context == "colima":
            return "default"
        if context.startswith("colima-") and len(context) > len("colima-"):
            return context[len("colima-"):]
        return None

    def _colima_ssh_command(self, *remote: str) -> list[str]:
        command = [_pkg().which("colima") or "colima"]
        if self.should_use_colima():
            profile = self._colima_profile_for_context(self.effective_docker_context())
            if profile is not None:
                command.extend(["--profile", profile])
        return [*command, "ssh", "--", *remote]

    def engine_script_env(self) -> dict[str, str]:
        env = self.docker_env()
        context = self.effective_docker_context()
        env["XENOID_DOCKER_CONTEXT"] = context
        if self.should_use_colima():
            profile = self._colima_profile_for_context(context)
            if profile is not None:
                env["XENOID_COLIMA_PROFILE"] = profile
        return env

    def _append_colima_mode(self, command: list[str]) -> None:
        command.append("--colima")
        profile = self._colima_profile_for_context(self.effective_docker_context())
        if profile is not None:
            command.extend(["--colima-profile", profile])

    def effective_docker_context(self) -> str:
        configured = (self.cfg.docker_context or "").strip()
        if configured:
            return configured
        return "colima" if self.should_use_colima() else "default"

    def docker_env(self) -> dict[str, str]:
        env = _pkg().os.environ.copy()
        env.pop("DOCKER_CONTEXT", None)
        env.pop("DOCKER_HOST", None)
        env["DOCKER_CONTEXT"] = self.effective_docker_context()
        env["XENOID_PROJECT"] = str(self.context.project_root)
        env["XENOID_INSTANCE"] = self.context.instance_name
        return env

    def docker_base_cmd(self) -> list[str]:
        docker = _pkg().which("docker") or "docker"
        return [docker, "--context", self.effective_docker_context()]

    def _owner_label_args(self) -> list[str]:
        return [
            argument
            for key, value in sorted(self.lease.owner_labels.items())
            for argument in ("--label", f"{key}={value}")
        ]

    def _google_label_values(self) -> dict[str, str]:
        spec = self.google_runtime_spec("container-labels", require_assets=False)
        identity = _pkg().expected_binding_identity(spec)
        return {
            GOOGLE_LABEL_PROVIDER: identity["provider"],
            GOOGLE_LABEL_RELEASE: identity["release"],
            GOOGLE_LABEL_SPEC: identity["specSha256"],
            GOOGLE_LABEL_DATA_COMPAT: identity["dataCompatibilitySha256"],
        }

    def _google_label_args(self) -> list[str]:
        return [
            argument
            for key, value in sorted(self._google_label_values().items())
            for argument in ("--label", f"{key}={value}")
        ]

    def _runtime_image_label_args(self) -> list[str]:
        record = self.selected_runtime_image()
        values = {
            _RUNTIME_SCHEMA_LABEL: "1",
            _RUNTIME_INPUT_LABEL: str(record["inputSha256"]),
            _RUNTIME_BOOT_INPUT_LABEL: str(record["bootInputSha256"]),
            _RUNTIME_BASE_IMAGE_LABEL: str(record["baseImageId"]),
        }
        return [
            argument
            for key, value in sorted(values.items())
            for argument in ("--label", f"{key}={value}")
        ]

    def _managed_container_labels_match(self, labels: Any) -> bool:
        if not isinstance(labels, dict):
            return False
        expected = {
            **self.lease.owner_labels,
            **self._google_label_values(),
        }
        return all(labels.get(key) == value for key, value in expected.items()) and not any(
            key.startswith("dev.xenoid.google_") and key not in expected
            for key in labels
        )

    def _inspect_docker_object(
        self,
        object_type: str,
        name: str,
        *,
        timeout: Optional[float] = None,
    ) -> tuple[Optional[dict[str, Any]], Any]:
        cache_key = (object_type, name)
        inspect_lock = getattr(self, "_docker_inspect_lock", None)
        if inspect_lock is not None:
            with inspect_lock:
                cache = getattr(self, "_docker_inspect_cache", None)
                if cache is not None and cache_key in cache:
                    return cache[cache_key]
        proc = _pkg().run(
            [*self.docker_base_cmd(), object_type, "inspect", name],
            env=self.docker_env(),
            timeout=timeout,
        )
        if proc.returncode != 0:
            result: tuple[Optional[dict[str, Any]], Any] = (None, proc)
        else:
            try:
                payload = json.loads(proc.stdout)
            except (TypeError, json.JSONDecodeError):
                result = ({}, proc)
            else:
                if (
                    not isinstance(payload, list)
                    or len(payload) != 1
                    or not isinstance(payload[0], dict)
                ):
                    result = ({}, proc)
                else:
                    result = (payload[0], proc)
        if inspect_lock is not None:
            with inspect_lock:
                cache = getattr(self, "_docker_inspect_cache", None)
                if cache is not None:
                    cache[cache_key] = result
        return result

    def docker_network_command(self) -> list[str]:
        return [
            *self.docker_base_cmd(),
            "network",
            "create",
            "--driver",
            "bridge",
            "--opt",
            f"com.docker.network.bridge.name={self.lease.bridge_name}",
            *self._owner_label_args(),
            "--subnet",
            self.lease.ipv4_subnet,
            "--gateway",
            self.lease.ipv4_gateway,
            "--ipv6",
            "--subnet",
            self.lease.ipv6_subnet,
            "--gateway",
            self.lease.ipv6_gateway,
            self.lease.network_name,
        ]

    def _network_matches_lease(self, network: dict[str, Any]) -> bool:
        ipam = network.get("IPAM")
        configs = ipam.get("Config") if isinstance(ipam, dict) else None
        if not isinstance(configs, list):
            return False
        allocations = {
            (entry.get("Subnet"), entry.get("Gateway"))
            for entry in configs
            if isinstance(entry, dict)
        }
        expected_allocations = {
            (self.lease.ipv4_subnet, self.lease.ipv4_gateway),
            (self.lease.ipv6_subnet, self.lease.ipv6_gateway),
        }
        options = network.get("Options")
        return (
            network.get("Name") == self.lease.network_name
            and network.get("Driver") == "bridge"
            and network.get("EnableIPv6") is True
            and network.get("Labels") == self.lease.owner_labels
            and allocations == expected_allocations
            and isinstance(options, dict)
            and options.get("com.docker.network.bridge.name") == self.lease.bridge_name
        )

    def ensure_network(self) -> dict[str, Any]:
        network, _ = self._inspect_docker_object(
            "network",
            self.lease.network_name,
        )
        if network is not None:
            if network and self._network_matches_lease(network):
                return {"ok": True, "exists": True}
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "Docker network is not owned by this instance",
            }
        command = self.docker_network_command()
        proc = _pkg().run(command, env=self.docker_env())
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "Docker network creation failed",
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "command": command,
            }
        created, _ = self._inspect_docker_object("network", self.lease.network_name)
        verified = bool(created and self._network_matches_lease(created))
        return {
            "ok": verified,
            "created": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "command": command,
            **(
                {}
                if verified
                else {
                    "error": "resource_conflict",
                    "message": "created Docker network identity is invalid",
                }
            ),
        }

    def docker_volume_command(self) -> list[str]:
        return [
            *self.docker_base_cmd(),
            "volume",
            "create",
            *self._owner_label_args(),
            self.lease.volume_name,
        ]

    def _volume_matches_lease(self, volume: dict[str, Any]) -> bool:
        return (
            volume.get("Name") == self.lease.volume_name
            and volume.get("Driver") == "local"
            and volume.get("Labels") == self.lease.owner_labels
            and isinstance(volume.get("Mountpoint"), str)
            and str(volume.get("Mountpoint")).startswith("/")
        )

    def ensure_volume(self) -> dict[str, Any]:
        volume, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        if volume is not None:
            if volume and self._volume_matches_lease(volume):
                return {"ok": True, "exists": True, "volume": volume}
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "Docker volume is not owned by this instance",
            }
        command = self.docker_volume_command()
        proc = _pkg().run(command, env=self.docker_env())
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "Docker volume creation failed",
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "command": command,
            }
        created, _ = self._inspect_docker_object("volume", self.lease.volume_name)
        verified = bool(created and self._volume_matches_lease(created))
        return {
            "ok": verified,
            "created": True,
            "volume": created,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "command": command,
            **(
                {}
                if verified
                else {
                    "error": "resource_conflict",
                    "message": "created Docker volume identity is invalid",
                }
            ),
        }

    def _engine_host_shell(self, script: str, *, timeout: int = 120) -> Any:
        if self._shared_protection_capability is not None:
            return self._shared_protection_engine_shell(
                script,
                timeout=timeout,
            )
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            command = [
                *ssh_cmd,
                shlex.join(["sudo", "-n", "sh", "-c", script]),
            ]
        elif self.should_use_colima():
            command = self._colima_ssh_command("sudo", "-n", "sh", "-c", script)
        else:
            command = ["sudo", "-n", "sh", "-c", script]
        return _pkg().run(command, timeout=timeout, env=self.docker_env())

    @staticmethod
    def _parse_engine_meminfo(raw: str) -> Optional[dict[str, int]]:
        values: dict[str, int] = {}
        for line in raw.splitlines():
            match = re.fullmatch(r"([A-Za-z_()]+):\s+([0-9]+)\s+kB", line.strip())
            if match:
                values[match.group(1)] = int(match.group(2))
        total_kib = values.get("MemTotal", 0)
        available_kib = values.get("MemAvailable", 0)
        if total_kib <= 0 or available_kib < 0:
            return None
        warning_kib = max(512 * 1024, total_kib // 10)
        return {
            "totalBytes": total_kib * 1024,
            "availableBytes": available_kib * 1024,
            "warningThresholdBytes": warning_kib * 1024,
        }

    def runtime_memory_status(
        self,
        container: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        if container is None:
            inspected, _ = self._inspect_docker_object(
                "container",
                self.lease.container_name,
            )
            container = inspected
        state = container.get("State") if isinstance(container, Mapping) else None
        oom_killed = bool(
            isinstance(state, Mapping) and state.get("OOMKilled") is True
        )
        probe = self._engine_host_shell("cat /proc/meminfo", timeout=10)
        memory = (
            self._parse_engine_meminfo(str(probe.stdout or ""))
            if probe.returncode == 0
            else None
        )
        pressure = bool(
            memory is not None
            and memory["availableBytes"] <= memory["warningThresholdBytes"]
        )
        result: dict[str, Any] = {
            "ok": not oom_killed,
            "oomKilled": oom_killed,
            "pressure": pressure,
            "deviceMemoryIsVirtual": True,
        }
        if memory is not None:
            result["engineHost"] = memory
        else:
            result["probeError"] = (
                str(probe.stderr or "").strip() or "engine host memory unavailable"
            )
        if oom_killed:
            result["error"] = "runtime_oom_killed"
            result["message"] = (
                "Android runtime was killed by Docker/VM memory pressure; "
                "increase the host or Colima memory budget, or reduce the workload"
            )
        elif pressure and memory is not None:
            result["warning"] = (
                "Docker engine host memory is low; the Android 12 GiB device "
                "identity is virtual and does not reserve host memory"
            )
        return result

    def docker_exec(
        self,
        args: list[str],
        timeout: float = 15,
    ) -> dict[str, Any]:
        if _pkg().which("docker") is None:
            return {"ok": False, "error": "docker not found"}
        deadline = _pkg().time.monotonic() + max(0.0, timeout)
        container, error = self._owned_container_record(timeout=timeout)
        if container is None:
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": error,
            }
        remaining = deadline - _pkg().time.monotonic()
        if remaining <= 0:
            return {"ok": False, "error": "docker_exec_timeout"}
        cmd = [*self.docker_base_cmd(), "exec", container["Id"], *args]
        try:
            proc = _pkg().run(cmd, timeout=remaining, env=self.docker_env())
        except Exception as e:
            return {"ok": False, "error": str(e), "command": cmd}
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr, "command": cmd}

    def docker_wait_boot(self, timeout_sec: int = 120) -> dict[str, Any]:
        """Wait for Android boot via docker exec; independent of adb state."""
        deadline = _pkg().time.time() + timeout_sec
        last: dict[str, Any] = {}
        backoff = 0.25
        while _pkg().time.time() < deadline:
            r = self.docker_exec(["getprop", "sys.boot_completed"], timeout=10)
            last = r
            if r.get("ok") and r.get("stdout", "").strip() == "1":
                return {"ok": True}
            _pkg().time.sleep(min(backoff, max(0.05, deadline - _pkg().time.time())))
            backoff = min(1.0, backoff * 2.0)
        return {"ok": False, "error": "timeout waiting for Android boot via docker exec", "last": last}

    def runtime_preflight(self) -> dict[str, Any]:
        script = self.context.project_root / "scripts" / "redroid-preflight.sh"
        proc = _pkg().run([str(script)], env=self.engine_script_env())
        try:
            data = json.loads(proc.stdout)
        except Exception:
            data = {"ok": proc.returncode == 0, "stdout": proc.stdout, "stderr": proc.stderr}
        data["returncode"] = proc.returncode
        return data
