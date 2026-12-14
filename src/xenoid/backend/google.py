# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import concurrent.futures
import hashlib
import re
import selectors
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from ..config import InstanceError
from ..google_services import (
    GoogleServicesError,
    MICROG_PLAY_RELEASE,
    MICROG_REAL_CERT_SHA256,
    PROVIDER_MICROG,
    PROVIDER_NONE,
    ReleaseSpec,
)
from ..storage import StorageError

from ._constants import (
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _SHA256_PATTERN,
    _pkg,
    _runtime_archetype,
)


def _google_identity_capability_model(
    provider: str,
    runtime_state: str,
    *,
    offline_identity_seeded: bool,
) -> dict[str, Any]:
    model = _pkg().capability_model(provider, runtime_state)
    if not offline_identity_seeded:
        return model
    capabilities = dict(model["capabilities"])
    capabilities["cloudMessaging"] = {
        "scope": "runtime-release",
        "runtimeState": "unsupported",
        "releaseState": "unsupported",
        "evidence": "offline-checkin-disabled",
    }
    return {
        **model,
        "requiredCapabilities": [
            name
            for name in model["requiredCapabilities"]
            if name != "cloudMessaging"
        ],
        "capabilities": capabilities,
    }


class GoogleMixin:
    def _google_binding_preflight(
        self,
        spec: Optional[ReleaseSpec],
    ) -> dict[str, Any]:
        binding_store = _pkg().GoogleBindingStore(self.context, self.lease)
        binding = binding_store.load()
        storage = _pkg().StorageStateStore(self.context, self.lease).load()
        legacy = self._legacy_engine_record()
        volume, inspected = self._inspect_docker_object(
            "volume",
            self.lease.volume_name,
        )
        if volume == {}:
            raise GoogleServicesError(
                "google_services_freshness_unknown",
                "cannot inspect the instance data volume identity",
            )
        missing = "no such volume" in str(inspected.stderr or "").lower()
        freshness_known = volume is not None or missing
        fresh = (
            freshness_known
            and volume is None
            and storage is None
            and legacy is None
        )
        legacy_actual_none = (
            spec is None
            and not fresh
            and (volume is not None or storage is not None or legacy is not None)
        )
        decision = _pkg().transition_decision(
            spec,
            binding,
            freshness_known=freshness_known,
            fresh=fresh,
            legacy_actual_none=legacy_actual_none,
        )
        return {
            **decision,
            "binding": binding,
            "storagePresent": storage is not None,
            "volumePresent": volume is not None,
            "legacyPresent": legacy is not None,
        }

    def google_services_configuration_mutable(self) -> dict[str, Any]:
        current = _pkg().GoogleBindingStore(self.context, self.lease).load()
        storage = _pkg().StorageStateStore(self.context, self.lease).load()
        legacy = self._legacy_engine_record()
        volume, inspected = self._inspect_docker_object(
            "volume",
            self.lease.volume_name,
        )
        missing = "no such volume" in str(inspected.stderr or "").lower()
        known = volume is not None or missing
        mutable = (
            current is None
            and storage is None
            and legacy is None
            and known
            and volume is None
        )
        return {
            "ok": mutable,
            "mutable": mutable,
            "binding": _pkg().public_binding(current),
            "storagePresent": storage is not None,
            "volumePresent": volume is not None,
            "legacyPresent": legacy is not None,
            **(
                {}
                if mutable
                else {
                    "error": (
                        "google_services_new_instance_required"
                        if known
                        else "google_services_freshness_unknown"
                    ),
                    "message": (
                        "Google services configuration is immutable after Android data exists"
                        if known
                        else "cannot prove that this instance has no Android data"
                    ),
                }
            ),
        }

    def _begin_google_binding(
        self,
        spec: Optional[ReleaseSpec],
        preflight: dict[str, Any],
    ) -> dict[str, Any]:
        store = _pkg().GoogleBindingStore(self.context, self.lease)
        existing = preflight.get("binding")
        if isinstance(existing, dict):
            return existing
        source = (
            "legacy"
            if preflight.get("transition") == "legacy-none"
            else "fresh"
        )
        pending = store.pending(spec, source)
        if preflight.get("transition") == "legacy-none":
            return store.commit(pending)
        return pending

    def _commit_google_binding(
        self,
        binding: Mapping[str, Any],
    ) -> dict[str, Any]:
        return _pkg().GoogleBindingStore(self.context, self.lease).commit(binding)

    def google_services_bootstrap_gate(
        self,
        spec: Optional[ReleaseSpec],
    ) -> dict[str, Any]:
        if spec is None:
            return self._google_services_gate_absent()
        if spec.provider == PROVIDER_MICROG:
            return self._google_services_gate_microg(spec)
        raise GoogleServicesError(
            "google_services_release_retired",
            "the configured Google services release is retired; create a new instance with a production release",
        )

    def _google_services_gate_absent(self) -> dict[str, Any]:
        packages: dict[str, Any] = {}
        package_ok = True
        for package in (
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.android.vending",
        ):
            path = self.adb(["shell", "pm", "path", package], timeout=20)
            output = str(path.get("stdout") or "").strip()
            present = path.get("ok") is True and "package:" in output
            packages[package] = {
                "present": present,
                "expected": False,
                "path": output if present else None,
            }
            package_ok = package_ok and not present
        release = self.adb(["shell", "getprop", "ro.build.version.release"])
        abilist = self.adb(["shell", "getprop", "ro.product.cpu.abilist"])
        product = self.adb(["shell", "getprop", "ro.build.product"])
        expected_arch = _runtime_archetype(self)
        platform_ok = (
            str(release.get("stdout") or "").strip() == expected_arch.android_release
            and str(product.get("stdout") or "").strip() == expected_arch.device
            and str(abilist.get("stdout") or "").strip() == "arm64-v8a"
        )
        ok = bool(package_ok and platform_ok)
        return {
            "ok": ok,
            "provider": PROVIDER_NONE,
            "packages": packages,
            "platform": {
                "release": str(release.get("stdout") or "").strip(),
                "product": str(product.get("stdout") or "").strip(),
                "abilist": str(abilist.get("stdout") or "").strip(),
                "ok": platform_ok,
            },
            **(
                {}
                if ok
                else {
                    "error": "google_services_runtime_not_ready",
                    "message": "unexpected Google services packages are present",
                }
            ),
        }

    # -- microG minimal live acceptance -------------------------------------
    _EXIT_REASONS_IGNORE = {
        "EXIT_SELF",
        "LOW_MEMORY",
        "USER_REQUESTED",
        "USER_STOPPED",
        "OTHER",
        "FREEZER",
        "PACKAGE_STATE_CHANGE",
        "PACKAGE_UPDATED",
    }
    _EXIT_REASONS_FAIL_ONCE = {"ANR", "INITIALIZATION_FAILURE"}
    _EXIT_REASONS_CRASH_CLASS = {
        "SIGNALED",
        "CRASH",
        "CRASH_NATIVE",
        "EXCESSIVE_RESOURCE_USAGE",
        "DEPENDENCY_DIED",
    }
    _EXIT_REASON_BY_CODE = {
        1: "EXIT_SELF",
        2: "SIGNALED",
        3: "LOW_MEMORY",
        4: "CRASH",
        5: "CRASH_NATIVE",
        6: "ANR",
        7: "INITIALIZATION_FAILURE",
        9: "EXCESSIVE_RESOURCE_USAGE",
        10: "USER_REQUESTED",
        11: "USER_STOPPED",
        12: "DEPENDENCY_DIED",
        13: "OTHER",
        14: "FREEZER",
        15: "PACKAGE_STATE_CHANGE",
        16: "PACKAGE_UPDATED",
    }

    def _adb_shell_text(self, args: list[str], timeout: float = 20) -> Optional[str]:
        result = self.adb(["shell", *args], timeout=timeout)
        if result.get("ok") is not True:
            return None
        return str(result.get("stdout") or "")

    def _adb_read_file_bytes(self, device_path: str, timeout: float, max_bytes: int) -> Optional[bytes]:
        """Read one package-manager path without text decoding or unbounded capture."""
        adb_bin = _pkg().which("adb")
        if adb_bin is None:
            return None
        owned, _ = self._owned_container()
        if not owned:
            return None
        try:
            self.ensure_adb_tunnel(timeout=min(15.0, max(1.0, timeout)))
        except InstanceError:
            return None
        effective_timeout = _pkg().bounded_timeout(timeout)
        deadline = _pkg().time.monotonic() + (
            timeout if effective_timeout is None else effective_timeout
        )
        command = [
            adb_bin,
            "-s",
            self.adb_target,
            "exec-out",
            "cat",
            "--",
            device_path,
        ]
        try:
            process = _pkg().subprocess.Popen(
                command,
                stdout=_pkg().subprocess.PIPE,
                stderr=_pkg().subprocess.DEVNULL,
            )
        except (OSError, ValueError):
            return None
        selector = selectors.DefaultSelector()
        payload = bytearray()
        try:
            if process.stdout is None:
                raise OSError("ADB output pipe unavailable")
            selector.register(process.stdout, selectors.EVENT_READ)
            eof = False
            while not eof:
                remaining = deadline - _pkg().time.monotonic()
                if remaining <= 0:
                    raise _pkg().subprocess.TimeoutExpired(command, timeout)
                events = selector.select(remaining)
                if not events:
                    raise _pkg().subprocess.TimeoutExpired(command, timeout)
                for key, _ in events:
                    block = _pkg().os.read(
                        key.fileobj.fileno(),
                        min(1024 * 1024, max_bytes + 1 - len(payload)),
                    )
                    if not block:
                        eof = True
                        break
                    payload.extend(block)
                    if len(payload) > max_bytes:
                        raise OSError("ADB output exceeds budget")
            remaining = deadline - _pkg().time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining) != 0 or not payload:
                return None
            return bytes(payload)
        except (OSError, ValueError, subprocess.SubprocessError):
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=_pkg().bounded_timeout(5))
            except (OSError, subprocess.SubprocessError):
                pass
            return None
        finally:
            selector.close()
            if process.stdout is not None:
                process.stdout.close()

    def _device_file_sha256(self, device_path: str) -> Optional[str]:
        for command in (["sha256sum", device_path], ["toybox", "sha256sum", device_path]):
            output = self._adb_shell_text(command, timeout=60)
            if output:
                match = re.match(r"^([0-9a-f]{64})\s", output.strip())
                if match:
                    return match.group(1)
        return None

    @staticmethod
    def _parse_apksigner_verify_output(
        stdout: str,
        *,
        target_sdk: int = 33,
    ) -> tuple[Optional[str], bool, bool]:
        """Parse apksigner verify stdout into (active_signer, v3_verified, has_targeted).

        Rejects multi-signer v1/v2 APKs (multiple numbered Signer #N lines) and
        ambiguous SDK-targeted signers for ``target_sdk``.
        """
        plain_signers: list[str] = []
        targeted_signers: list[tuple[int, int, str]] = []
        v3_verified = False
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if re.fullmatch(
                r"Verified using v3(?:\.1)? scheme \(APK Signature Scheme v3(?:\.1)?\): true",
                line,
            ):
                v3_verified = True
                continue
            plain_match = re.fullmatch(
                r"Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})",
                line,
            )
            if plain_match:
                digest = plain_match.group(1).lower()
                plain_signers.append(digest)
                continue
            targeted_match = re.fullmatch(
                r"Signer \(minSdkVersion=(\d+), maxSdkVersion=(\d+)\) certificate SHA-256 digest: ([0-9a-fA-F]{64})",
                line,
            )
            if targeted_match:
                min_sdk = int(targeted_match.group(1))
                max_sdk = int(targeted_match.group(2))
                digest = targeted_match.group(3).lower()
                targeted_signers.append((min_sdk, max_sdk, digest))
        if targeted_signers:
            if plain_signers:
                return None, v3_verified, True
            covering = [
                digest
                for min_sdk, max_sdk, digest in targeted_signers
                if min_sdk <= target_sdk <= max_sdk
            ]
            if len(covering) != 1:
                return None, v3_verified, True
            return covering[0], True, True
        if len(plain_signers) != 1:
            return None, v3_verified, False
        return plain_signers[0], v3_verified, False

    @staticmethod
    def _parse_apksigner_lineage_output(stdout: str) -> Optional[list[str]]:
        """Parse apksigner lineage --print-certs output (oldest -> newest)."""
        entries: list[tuple[int, str]] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            match = re.fullmatch(
                r"Signer #(\d+) in lineage certificate SHA-256 digest: ([0-9a-fA-F]{64})",
                line,
            )
            if match:
                entries.append((int(match.group(1)), match.group(2).lower()))
        if not entries:
            return None
        expected_index = 1
        lineage: list[str] = []
        for index, digest in entries:
            if index != expected_index or digest in lineage:
                return None
            lineage.append(digest)
            expected_index += 1
        return lineage

    def _apk_signer_history(self, apk_bytes: bytes) -> Optional[list[str]]:
        apksigner = _pkg().which("apksigner")
        if apksigner is None:
            sdk_root = _pkg().os.environ.get("ANDROID_SDK_ROOT")
            candidate = Path(sdk_root) / "build-tools" / "35.0.0" / "apksigner" if sdk_root else None
            apksigner = str(candidate) if candidate is not None and candidate.exists() else None
        if apksigner is None:
            return None
        with tempfile.TemporaryDirectory(prefix="xenoid-gate-apk-") as temp:
            apk_path = Path(temp) / "component.apk"
            apk_path.write_bytes(apk_bytes)
            apk_path.chmod(0o600)
            try:
                proc = _pkg().run(
                    [apksigner, "verify", "--verbose", "--print-certs", str(apk_path)],
                    capture=True,
                    timeout=120,
                )
            except Exception:
                return None
            if proc.returncode != 0:
                return None
            active_signer, v3_verified, has_targeted = self._parse_apksigner_verify_output(
                str(proc.stdout or ""),
                target_sdk=33,
            )
            if active_signer is None:
                return None
            if v3_verified:
                try:
                    lineage_proc = _pkg().run(
                        [apksigner, "lineage", "--in", str(apk_path), "--print-certs"],
                        capture=True,
                        timeout=120,
                    )
                except Exception:
                    return None
                if lineage_proc.returncode == 0:
                    lineage = self._parse_apksigner_lineage_output(
                        str(lineage_proc.stdout or "")
                    )
                    if not lineage or active_signer not in lineage:
                        return None
                    # A future SDK-targeted key can be in the valid lineage
                    # without being Android 13's active signer yet.
                    return lineage[:lineage.index(active_signer) + 1]
                if has_targeted:
                    # SDK-targeted (v3.1) rotation must carry a parseable lineage.
                    return None
            return [active_signer]

    @staticmethod
    def _signer_history_matches_lineage(
        history: Optional[list[str]],
        pinned_history: list[str],
    ) -> Optional[str]:
        """Validate chronological oldest->newest lineage anchored at pinned_history."""
        if (
            not isinstance(history, list)
            or not history
            or not pinned_history
            or len(history) < len(pinned_history)
            or len(history) != len(set(history))
        ):
            return None
        if any(
            not isinstance(item, str) or _SHA256_PATTERN.fullmatch(item) is None
            for item in history
        ):
            return None
        if history[: len(pinned_history)] != pinned_history:
            return None
        return history[-1]

    def _microg_component_record(
        self,
        spec: ReleaseSpec,
        component: Mapping[str, Any],
    ) -> dict[str, Any]:
        package = str(component["package"])
        factory_path = str(component["runtimePath"])
        min_version = int(component["versionCode"])
        pinned_history = [str(item) for item in component["signingCertificateHistorySha256"]]
        record: dict[str, Any] = {
            "package": package,
            "codePath": None,
            "versionCode": None,
            "versionName": None,
            "signerSha256": None,
            "enabled": False,
            "system": False,
            "privileged": False,
            "updatedSystemApp": False,
            "processState": "failed",
            "ok": False,
            "code": "google_services_component_mismatch",
        }
        path_output = self._adb_shell_text(["pm", "path", package], timeout=20)
        code_path = ""
        for line in (path_output or "").splitlines():
            if line.startswith("package:"):
                code_path = line[len("package:"):].strip()
                break
        if not code_path:
            return record
        record["codePath"] = code_path
        enabled_list = self._adb_shell_text(["pm", "list", "packages", "-e", package], timeout=20)
        record["enabled"] = enabled_list is not None and f"package:{package}" in enabled_list
        dump = self._adb_shell_text(["dumpsys", "package", package], timeout=30)
        if not dump:
            return record
        version_code_match = re.search(r"^\s*versionCode=(\d+)", dump, flags=re.MULTILINE)
        version_name_match = re.search(r"^\s*versionName=(\S*)", dump, flags=re.MULTILINE)
        flags_match = re.search(r"^\s*flags=\[(.*?)\]", dump, flags=re.MULTILINE)
        private_flags_match = re.search(r"^\s*privateFlags=\[(.*?)\]", dump, flags=re.MULTILINE)
        if version_code_match is None or private_flags_match is None or flags_match is None:
            return record
        version_code = int(version_code_match.group(1))
        flags = flags_match.group(1)
        private_flags = private_flags_match.group(1)
        record["versionCode"] = version_code
        record["versionName"] = version_name_match.group(1) if version_name_match else None
        record["system"] = "SYSTEM" in flags
        record["privileged"] = "PRIVILEGED" in private_flags
        record["updatedSystemApp"] = "UPDATED_SYSTEM_APP" in flags
        if version_code < min_version:
            return record
        if not (record["enabled"] and record["system"] and record["privileged"]):
            return record
        if code_path == factory_path:
            digest = self._device_file_sha256(code_path)
            if digest is None or digest != str(component["sha256"]):
                return record
            record["signerSha256"] = pinned_history[0]
        else:
            if package == "com.google.android.gms":
                # The daemon's pinned-surface predicate accepts only the exact
                # factory GmsCore install; an updated GmsCore wedges activation
                # after journaling, so the gate rejects it while the surface is
                # still observational. Legitimate Play Store self-updates keep
                # the update-tolerant path below.
                return record
            if not record["updatedSystemApp"] or not code_path.startswith("/data/app/"):
                return record
            apk_bytes = self._adb_read_file_bytes(code_path, timeout=120, max_bytes=512 * 1024 * 1024)
            if apk_bytes is None:
                return record
            history = self._apk_signer_history(apk_bytes)
            active_signer = self._signer_history_matches_lineage(history, pinned_history)
            if active_signer is None:
                return record
            record["signerSha256"] = active_signer
        record["ok"] = True
        record["code"] = None
        return record

    def rollback_google_play_store(self) -> dict[str, Any]:
        """Uninstall any /data/app Play Store update to restore factory Phonesky."""
        if self.cfg.google_services_provider != PROVIDER_MICROG:
            return {
                "ok": False,
                "rolledBack": False,
                "error": "google_services_rollback_unsupported",
                "message": "Play Store rollback is supported only on microG instances",
            }
        try:
            spec = self.google_runtime_spec("rollback-store", require_assets=False)
        except GoogleServicesError as exc:
            return {"ok": False, "rolledBack": False, "error": exc.code}
        if spec is None or spec.provider != PROVIDER_MICROG:
            return {
                "ok": False,
                "rolledBack": False,
                "error": "google_services_rollback_unsupported",
            }
        container, error = self._owned_container_record()
        state = container.get("State") if isinstance(container, Mapping) else None
        if not isinstance(state, Mapping) or state.get("Running") is not True:
            return {
                "ok": False,
                "rolledBack": False,
                "error": "runtime_not_running",
                "message": error or "owned Android runtime is not running",
            }
        play_store = spec.component("playStoreSeed")
        package = str(play_store["package"])
        factory_path = str(play_store["runtimePath"])
        if self._device_file_sha256(factory_path) != play_store["sha256"]:
            return {"ok": False, "rolledBack": False, "error": "google_services_store_factory_invalid"}
        before = self._microg_component_record(spec, play_store)
        before_path = str(before.get("codePath") or "")
        if (
            before.get("ok") is True
            and before_path == factory_path
            and before.get("updatedSystemApp") is not True
        ):
            return {
                "ok": True,
                "rolledBack": False,
                "unchanged": True,
                "package": package,
                "codePath": before_path,
                "versionCode": before.get("versionCode"),
                "versionName": before.get("versionName"),
                "signerSha256": before.get("signerSha256"),
            }
        if (
            before.get("updatedSystemApp") is not True
            and not before_path.startswith("/data/app/")
        ):
            return {
                "ok": False,
                "rolledBack": False,
                "error": "google_services_store_rollback_not_applicable",
                "package": package,
                "codePath": before_path or None,
            }
        uninstalled = self.adb(["shell", "pm", "uninstall", package], timeout=60)
        stdout = str(uninstalled.get("stdout") or "").strip()
        if uninstalled.get("ok") is not True or "Success" not in stdout:
            return {
                "ok": False,
                "rolledBack": False,
                "error": "google_services_store_rollback_failed",
                "package": package,
            }
        after = self._microg_component_record(spec, play_store)
        if (
            after.get("ok") is not True
            or after.get("codePath") != factory_path
            or after.get("updatedSystemApp") is True
        ):
            return {
                "ok": False,
                "rolledBack": False,
                "error": "google_services_store_rollback_failed",
                "package": package,
                "codePath": after.get("codePath"),
            }
        return {
            "ok": True,
            "rolledBack": True,
            "unchanged": False,
            "package": package,
            "codePath": after.get("codePath"),
            "versionCode": after.get("versionCode"),
            "versionName": after.get("versionName"),
            "signerSha256": after.get("signerSha256"),
        }

    @staticmethod
    def _should_auto_rollback_play_store(
        spec: Optional[ReleaseSpec],
        gate: Mapping[str, Any],
    ) -> bool:
        if spec is None or spec.provider != PROVIDER_MICROG or gate.get("ok") is True:
            return False
        components = gate.get("components")
        checks = gate.get("checks")
        if not isinstance(components, Mapping) or not isinstance(checks, Mapping):
            return False
        play_store = components.get("playStoreSeed")
        if not isinstance(play_store, Mapping):
            return False
        code_path = str(play_store.get("codePath") or "")
        if play_store.get("updatedSystemApp") is not True or not code_path.startswith("/data/app/"):
            return False
        components_failed = (
            isinstance(checks.get("components"), Mapping)
            and checks["components"].get("ok") is not True
            and play_store.get("signerSha256") is None
        )
        launcher_failed = (
            isinstance(checks.get("playStoreLauncher"), Mapping)
            and checks["playStoreLauncher"].get("ok") is not True
        )
        stability_failed = (
            isinstance(checks.get("processStability"), Mapping)
            and checks["processStability"].get("ok") is not True
            and checks["processStability"].get("code") == "google_services_store_process_unstable"
        )
        return bool(components_failed or launcher_failed or stability_failed)

    @staticmethod
    def _parse_exit_info(payload: str, packages: set[str]) -> Optional[list[dict[str, Any]]]:
        """Parse dumpsys activity exit-info, returning records for the given packages."""
        records: list[dict[str, Any]] = []
        tracked = False
        current_package = ""
        pending: Optional[dict[str, Any]] = None
        for line in payload.splitlines():
            stripped = line.strip()
            package_match = re.match(r"^package: (\S+)$", stripped)
            if package_match:
                if pending is not None:
                    return None
                current_package = package_match.group(1)
                tracked = current_package in packages
                continue
            if not tracked:
                continue
            if stripped.startswith("Historical Process Exit"):
                continue
            if stripped.startswith("ApplicationExitInfo"):
                if pending is not None:
                    return None
                pending = {"package": current_package}
                continue
            if stripped.startswith("timestamp="):
                if pending is None:
                    return None
                timestamp_match = re.match(
                    r"^timestamp=(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\s+pid=\d+",
                    stripped,
                )
                if timestamp_match is None:
                    return None
                pending["timestamp"] = timestamp_match.group(1)
                continue
            if stripped.startswith("process="):
                if pending is None or "timestamp" not in pending:
                    return None
                reason_match = re.search(r"\breason=(\d+)", stripped)
                if reason_match is None:
                    return None
                pending["reasonCode"] = int(reason_match.group(1))
                records.append(pending)
                pending = None
                continue
        if pending is not None:
            return None
        return records

    @staticmethod
    def _parse_exit_timestamp(value: str, tz_offset: str) -> Optional[float]:
        match = re.fullmatch(r"([+-])(\d{2})(\d{2})", tz_offset or "")
        offset = 0
        if match:
            sign = 1 if match.group(1) == "+" else -1
            offset = sign * (int(match.group(2)) * 3600 + int(match.group(3)) * 60)
        for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%y %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
            try:
                parsed = datetime.strptime(value[:19], fmt)
            except ValueError:
                continue
            return parsed.replace(tzinfo=timezone.utc).timestamp() - offset
        return None

    def _microg_exit_history(self, packages: set[str], deadline: float) -> dict[str, Any]:
        unavailable = {"ok": False, "code": "google_services_process_unstable", "detail": "exitInfoUnavailable"}
        remaining = deadline - _pkg().time.monotonic()
        if remaining <= 0:
            return unavailable
        payload = self._adb_shell_text(
            ["dumpsys", "activity", "exit-info"],
            timeout=min(20.0, max(1.0, remaining)),
        )
        if payload is None or not payload.strip():
            return unavailable
        encoded = payload.encode("utf-8", "replace")
        if len(encoded) > 256 * 1024:
            return unavailable
        records = self._parse_exit_info(payload, packages)
        if records is None or len(records) > 32:
            return unavailable
        uptime_output = self._adb_shell_text(["cat", "/proc/uptime"], timeout=10)
        epoch_output = self._adb_shell_text(["date", "+%s"], timeout=10)
        zone_output = self._adb_shell_text(["date", "+%z"], timeout=10)
        if not uptime_output or not epoch_output:
            return unavailable
        try:
            uptime_seconds = float(uptime_output.split()[0])
            now_seconds = int(epoch_output.strip())
        except (ValueError, IndexError):
            return unavailable
        boot_epoch = now_seconds - uptime_seconds
        relevant: dict[str, list[dict[str, Any]]] = {package: [] for package in packages}
        for record in records:
            package = record["package"]
            if package not in relevant:
                continue
            reason = self._EXIT_REASON_BY_CODE.get(record["reasonCode"])
            if reason is None:
                return unavailable
            timestamp = self._parse_exit_timestamp(record["timestamp"], (zone_output or "").strip())
            if timestamp is None:
                return unavailable
            if timestamp < boot_epoch - 60:
                continue
            relevant[package].append({"reason": reason, "timestamp": timestamp})
        now = _pkg().time.time()
        for package, entries in relevant.items():
            crash_recent = 0
            for entry in entries:
                reason = entry["reason"]
                if reason in self._EXIT_REASONS_IGNORE:
                    continue
                if reason in self._EXIT_REASONS_FAIL_ONCE:
                    return {"ok": False, "code": "google_services_process_unstable", "detail": f"{package}:{reason}"}
                if reason in self._EXIT_REASONS_CRASH_CLASS and now - entry["timestamp"] <= 600:
                    crash_recent += 1
            if crash_recent >= 2:
                return {"ok": False, "code": "google_services_process_unstable", "detail": f"{package}:crashLoop"}
        return {"ok": True, "code": None, "detail": None}

    def _microg_process_identity(self, process: str) -> Optional[tuple[int, int]]:
        # Read pid, /proc/<pid>/stat, and /proc/uptime in a single adb shell
        # invocation so callers avoid a second serial adb round-trip and know
        # exact continuous process uptime.
        output = self._adb_shell_text(
            [
                f"p=$(pidof {shlex.quote(process)}) || exit 1; "
                'set -- $p; [ $# -eq 1 ] || exit 1; '
                'printf "%s\\n" "$1"; cat "/proc/$1/stat" /proc/uptime'
            ],
            timeout=10,
        )
        if not output:
            return None
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if len(lines) < 2 or not lines[0].isdigit():
            return None
        pid = int(lines[0])
        try:
            start_ticks = int(lines[1].rsplit(")", 1)[1].split()[19])
        except (ValueError, IndexError):
            return None
        if len(lines) >= 3:
            try:
                uptime_sec = float(lines[2].split()[0])
                age_sec = uptime_sec - (start_ticks / 100.0)
                ages = getattr(self, "_microg_last_process_age", None)
                if not isinstance(ages, dict):
                    ages = {}
                    self._microg_last_process_age = ages
                ages[process] = (pid, start_ticks, age_sec)
            except (ValueError, IndexError):
                pass
        return pid, start_ticks

    def _microg_process_stability(
        self,
        components: Mapping[str, Any],
        deadline: float,
        *,
        gms_process: str = "com.google.android.gms",
    ) -> dict[str, Any]:
        unstable = {"ok": False, "code": "google_services_process_unstable"}
        first = self._microg_process_identity(gms_process)
        if first is None:
            return {**unstable, "detail": "gmsCorePersistentMissing"}
        # If the live process already has >= 5.0s of uninterrupted continuous
        # uptime since start_ticks, skip the blind 5s sleep while still
        # re-reading identity and checking ActivityManager exit history.
        sleep_s = min(5.0, max(0.0, deadline - _pkg().time.monotonic()))
        ages = getattr(self, "_microg_last_process_age", None)
        if isinstance(ages, Mapping):
            recorded = ages.get(gms_process)
            if (
                isinstance(recorded, tuple)
                and len(recorded) == 3
                and recorded[0] == first[0]
                and recorded[1] == first[1]
            ):
                age_sec = float(recorded[2])
                if age_sec >= 5.0:
                    sleep_s = 0.0
                elif age_sec > 0.0:
                    sleep_s = min(5.0 - age_sec, max(0.0, deadline - _pkg().time.monotonic()))
        if sleep_s > 0.0:
            _pkg().time.sleep(sleep_s)
        second = self._microg_process_identity(gms_process)
        if second is None or second != first:
            return {**unstable, "detail": "gmsCorePersistentRestarted"}
        history = self._microg_exit_history(
            {"com.google.android.gms", "com.android.vending"},
            deadline,
        )
        if history.get("ok") is not True:
            return history
        store_state = "dormant"
        store_identity = self._microg_process_identity("com.android.vending")
        if store_identity is not None:
            store_state = "stable"
        else:
            receivers = self._adb_shell_text(
                [
                    "cmd",
                    "package",
                    "query-receivers",
                    "-a",
                    "android.intent.action.BOOT_COMPLETED",
                    "com.android.vending",
                ],
                timeout=20,
            )
            enabled = components.get("playStoreSeed", {}).get("enabled") is True
            if receivers is None or "com.android.vending" not in receivers or not enabled:
                store_state = "failed"
                return {**unstable, "detail": "playStoreDormantInvalid"}
        return {"ok": True, "code": None, "detail": None, "playStoreState": store_state}

    def _google_live_runtime_image(
        self, spec: Optional[ReleaseSpec]
    ) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        container, _ = self._inspect_docker_object(
            "container", self.lease.container_name
        )
        if (
            not isinstance(container, dict)
            or not self._container_has_lease_owner(container)
        ):
            return None
        image_id = container.get("Image")
        if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
            return None
        image, _ = self._inspect_docker_object("image", image_id)
        config = image.get("Config") if isinstance(image, dict) else None
        labels = config.get("Labels") if isinstance(config, dict) else None
        if (
            not isinstance(image, dict)
            or image.get("Id") != image_id
            or not isinstance(labels, dict)
            or labels.get(_RUNTIME_SCHEMA_LABEL) != "1"
        ):
            return None
        input_digest = labels.get(_RUNTIME_INPUT_LABEL)
        boot_input_digest = labels.get(_RUNTIME_BOOT_INPUT_LABEL)
        if (
            not isinstance(input_digest, str)
            or _SHA256_PATTERN.fullmatch(input_digest) is None
            or not isinstance(boot_input_digest, str)
            or _SHA256_PATTERN.fullmatch(boot_input_digest) is None
        ):
            return None
        google_labels_match = (
            all(labels.get(key) == value for key, value in spec.labels.items())
            if spec is not None
            else not any(key in labels for key in self._google_label_values())
        )
        if not google_labels_match:
            return None
        return (
            {
                "imageId": image_id,
                "derivedTag": image_id,
                "inputSha256": input_digest,
                "bootInputSha256": boot_input_digest,
            },
            image,
        )

    def _google_signature_runtime_image_matches(self, spec: ReleaseSpec) -> bool:
        return self._google_live_runtime_image(spec) is not None

    def _google_services_gate_microg(self, spec: ReleaseSpec) -> dict[str, Any]:
        deadline = _pkg().time.monotonic() + 120.0
        checks: dict[str, Any] = {}

        def _service_owner(action: str) -> Optional[str]:
            output = self._adb_shell_text(
                ["cmd", "package", "query-services", "--brief", "-a", action, "com.google.android.gms"],
                timeout=20,
            )
            if not output or "services found" not in output:
                return None
            for line in output.splitlines():
                stripped = line.strip()
                if stripped.startswith("com.google.android.gms/"):
                    return stripped
            return None

        # Fan out all independent read-only component, policy, service, and
        # image checks concurrently instead of running ~20 serial adb shells.
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            comp_futures = [
                (str(component["id"]), pool.submit(self._microg_component_record, spec, component))
                for component in spec.components
            ]
            f_gms_dump = pool.submit(
                self._adb_shell_text, ["dumpsys", "package", "com.google.android.gms"], 30
            )
            f_whitelist = pool.submit(
                self._adb_shell_text, ["dumpsys", "deviceidle", "whitelist"], 20
            )
            f_image = pool.submit(self._google_signature_runtime_image_matches, spec)
            f_account = pool.submit(self._adb_shell_text, ["dumpsys", "account"], 20)
            f_broker = pool.submit(_service_owner, "com.google.android.gms.common.service.START")
            f_registrar = pool.submit(_service_owner, "com.google.android.c2dm.intent.REGISTER")
            f_fused = pool.submit(
                _service_owner,
                "com.google.android.location.internal.GoogleLocationManagerService.START",
            )
            f_launcher = pool.submit(
                self.adb,
                [
                    "shell",
                    "cmd",
                    "package",
                    "resolve-activity",
                    "--brief",
                    "-a",
                    "android.intent.action.MAIN",
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "com.android.vending",
                ],
                timeout=20,
            )

            components: dict[str, Any] = {}
            components_ok = True
            for comp_id, fut in comp_futures:
                record = fut.result()
                components[comp_id] = record
                components_ok = components_ok and record["ok"] is True
            gms_dump = f_gms_dump.result()
            whitelist = f_whitelist.result()
            image_matches = f_image.result()
            authenticator_dump = f_account.result()
            broker_owner = f_broker.result()
            registrar_owner = f_registrar.result()
            fused_owner = f_fused.result()
            resolved = f_launcher.result()

        checks["components"] = {
            "ok": components_ok,
            "code": None if components_ok else "google_services_component_mismatch",
        }

        policy_ok = True
        if not gms_dump:
            policy_ok = False
        else:
            for permission in (
                "android.permission.CHANGE_DEVICE_IDLE_TEMP_WHITELIST",
                "android.permission.UPDATE_DEVICE_STATS",
                "android.permission.POST_NOTIFICATIONS",
            ):
                if f"{permission}: granted=true" not in gms_dump:
                    policy_ok = False
                    break
        if policy_ok:
            if whitelist is None or "com.google.android.gms" not in whitelist:
                policy_ok = False
        checks["productPolicy"] = {
            "ok": policy_ok,
            "code": None if policy_ok else "google_services_policy_mismatch",
        }

        signature_ok = bool(
            components.get("gmsCore", {}).get("ok") is True
            and components["gmsCore"]["signerSha256"] == MICROG_REAL_CERT_SHA256
            and components.get("gsfProxy", {}).get("ok") is True
            and components.get("playStoreSeed", {}).get("ok") is True
        )
        if signature_ok:
            signature_ok = image_matches
        checks["signaturePolicy"] = {
            "ok": signature_ok,
            "code": None if signature_ok else "google_services_signature_policy_mismatch",
        }

        service_missing = "google_services_service_unavailable"
        authenticator_ok = bool(
            authenticator_dump
            and "AuthenticatorDescription {type=com.google}" in authenticator_dump
            and "com.google.android.gms/" in authenticator_dump
        )
        checks["accountAuthenticator"] = {
            "ok": authenticator_ok,
            "code": None if authenticator_ok else service_missing,
        }

        broker_ok = broker_owner is not None
        checks["boundBroker"] = {"ok": broker_ok, "code": None if broker_ok else service_missing}
        registrar_ok = registrar_owner is not None
        checks["fcmRegistrar"] = {"ok": registrar_ok, "code": None if registrar_ok else service_missing}
        fused_ok = fused_owner is not None
        checks["fusedProvider"] = {"ok": fused_ok, "code": None if fused_ok else service_missing}
        resolved_lines = [
            line.strip()
            for line in str(resolved.get("stdout") or "").splitlines()
            if line.strip()
        ]
        resolved_text = resolved_lines[-1] if resolved_lines else ""
        launcher_ok = resolved.get("ok") is True and resolved_text.startswith("com.android.vending/")
        checks["playStoreLauncher"] = {
            "ok": launcher_ok,
            "code": None if launcher_ok else service_missing,
        }

        if components_ok:
            stability = self._microg_process_stability(components, deadline, gms_process="com.google.android.gms")
        else:
            stability = {"ok": False, "code": "google_services_component_mismatch", "detail": "componentsUnavailable"}
        stability_detail = str(stability.get("detail") or "")
        stability_code = (
            "google_services_store_process_unstable"
            if stability_detail.startswith("com.android.vending:") or stability_detail == "playStoreDormantInvalid"
            else stability.get("code")
        )
        checks["processStability"] = {"ok": stability.get("ok") is True, "code": stability_code}
        store_state = stability.get("playStoreState")
        if isinstance(store_state, str) and components.get("playStoreSeed", {}).get("ok") is True:
            components["playStoreSeed"]["processState"] = store_state
        if stability.get("ok") is True and components.get("gmsCore", {}).get("ok") is True:
            components["gmsCore"]["processState"] = "stable"
        if components.get("gsfProxy", {}).get("ok") is True:
            components["gsfProxy"]["processState"] = "dormant"

        ok = all(check.get("ok") is True for check in checks.values())
        for component in components.values():
            component.pop("ok", None)
            component.pop("code", None)
        return {
            "ok": ok,
            "checks": checks,
            "error": None if ok else "google_services_runtime_not_ready",
            "components": components,
        }

    def _offline_google_identity_seeded(self) -> bool:
        try:
            inspected = self.daemon_client(timeout=10.0).google_identity_inspect(
                timeout=10.0
            )
        except Exception:
            return False
        return bool(
            inspected.get("ok") is True
            and inspected.get("offlineSeeded") is True
            and inspected.get("gsfAndroidIdPresent") is True
            and isinstance(inspected.get("gsfAndroidIdSha256"), str)
            and _SHA256_PATTERN.fullmatch(inspected["gsfAndroidIdSha256"])
            is not None
        )

    def google_services_status(
        self,
        *,
        require_runtime: bool = False,
        _preobserved_runtime_image: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        with self._observation_cache():
            return self._google_services_status_cached(
                require_runtime=require_runtime,
                _preobserved_runtime_image=_preobserved_runtime_image,
            )

    def _google_services_status_cached(
        self,
        *,
        require_runtime: bool = False,
        _preobserved_runtime_image: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        provider = self.cfg.google_services_provider
        release = self.cfg.google_services_release
        spec: Optional[ReleaseSpec] = None
        host_ready = provider == PROVIDER_NONE
        error: Optional[str] = None
        host_error: Optional[str] = None
        try:
            spec = self.google_runtime_spec("status", require_assets=False)
            if spec is not None:
                _pkg().quick_validate_assets(self.context.project_root, spec)
                host_ready = True
        except GoogleServicesError as exc:
            host_error = exc.code
            error = host_error

        status = _pkg().base_status(provider, release, spec)
        binding: Optional[dict[str, Any]] = None
        binding_error: Optional[str] = None
        try:
            binding = _pkg().GoogleBindingStore(self.context, self.lease).load()
        except GoogleServicesError as exc:
            binding_error = exc.code
            error = error or binding_error
        binding_ok = (
            binding is not None
            and spec is not None
            and _pkg().binding_matches(binding, spec)
            and binding.get("state") == "committed"
        ) if provider != PROVIDER_NONE else (
            binding is None
            or (
                _pkg().binding_matches(binding, None)
                and binding.get("state") == "committed"
            )
        )

        desired_runtime: Optional[dict[str, Any]] = None
        image: Optional[dict[str, Any]] = None
        live_runtime_fallback = False
        try:
            if (
                isinstance(_preobserved_runtime_image, Mapping)
                and isinstance(_preobserved_runtime_image.get("derivedTag"), str)
                and _preobserved_runtime_image.get("imageId")
            ):
                desired_runtime = dict(_preobserved_runtime_image)
            else:
                desired_runtime = self.selected_runtime_image(spec=spec)
            image, _ = self._inspect_docker_object(
                "image",
                str(desired_runtime["derivedTag"]),
            )
        except (GoogleServicesError, InstanceError, OSError, RuntimeError, ValueError) as exc:
            live_runtime = self._google_live_runtime_image(spec)
            if live_runtime is None:
                error = error or getattr(exc, "code", "runtime_image_required")
            else:
                desired_runtime, image = live_runtime
                live_runtime_fallback = True
                host_ready = True
                if host_error is not None and error == host_error:
                    error = binding_error
        desired_image_id = (
            str(desired_runtime.get("imageId") or "")
            if desired_runtime is not None
            else ""
        )
        image_config = image.get("Config") if isinstance(image, dict) else None
        image_labels = (
            image_config.get("Labels")
            if isinstance(image_config, dict)
            else None
        )
        image_labels = image_labels if isinstance(image_labels, dict) else {}
        if spec is not None:
            image_labels_match: Optional[bool] = bool(
                desired_image_id
                and all(
                    image_labels.get(key) == value
                    for key, value in spec.labels.items()
                )
            )
        elif desired_image_id:
            image_labels_match = not any(
                key in image_labels for key in self._google_label_values()
            )
        else:
            image_labels_match = None

        container, _ = self._inspect_docker_object(
            "container",
            self.lease.container_name,
        )
        owned_container = bool(
            isinstance(container, dict)
            and container
            and self._container_has_lease_owner(container)
        )
        container_state = (
            container.get("State")
            if owned_container and isinstance(container, dict)
            else None
        )
        running = bool(
            isinstance(container_state, dict)
            and container_state.get("Running") is True
        )
        container_config = (
            container.get("Config")
            if owned_container and isinstance(container, dict)
            else None
        )
        container_labels = (
            container_config.get("Labels")
            if isinstance(container_config, dict)
            else None
        )
        container_labels_match = (
            self._managed_container_labels_match(container_labels)
            if owned_container
            else None
        )
        command_match = (
            container_config.get("Cmd") == self._android_boot_command(
                scope_nonce=self._runtime_scope_nonce() or "pending"
            )
            if isinstance(container_config, dict)
            else None
        )
        container_image_id = (
            str(container.get("Image") or "")
            if owned_container and isinstance(container, dict)
            else ""
        )
        if (
            live_runtime_fallback
            and owned_container
            and isinstance(container, dict)
            and desired_runtime is not None
        ):
            live_image_match = container_image_id == desired_image_id
            container_identity = {
                "ok": live_image_match,
                "match": "live-image" if live_image_match else "mismatch",
                "containerImageSha256": container_image_id or None,
                "desiredImageSha256": desired_image_id or None,
                "containerInputSha256": desired_runtime.get("inputSha256"),
                "desiredInputSha256": desired_runtime.get("inputSha256"),
                "containerBootInputSha256": desired_runtime.get("bootInputSha256"),
                "desiredBootInputSha256": desired_runtime.get("bootInputSha256"),
            }
        else:
            container_identity = (
                self._container_effective_image_identity(
                    container,
                    desired_runtime=desired_runtime,
                )
                if owned_container and isinstance(container, dict)
                else {"ok": False, "match": "absent"}
            )

        rootfs_source_id = ""
        volume, _ = self._inspect_docker_object(
            "volume",
            self.lease.volume_name,
        )
        if isinstance(volume, dict) and self._volume_matches_lease(volume):
            mountpoint = str(volume["Mountpoint"])
            marker = self._engine_host_shell(
                "cat "
                + shlex.quote(
                    f"{mountpoint}/xenoid-rootfs.img.sha256"
                )
                + " 2>/dev/null",
                timeout=30,
            )
            if marker.returncode == 0:
                rootfs_source_id = str(marker.stdout or "").strip()
        rootfs_image, _ = (
            self._inspect_docker_object("image", rootfs_source_id)
            if rootfs_source_id
            else (None, None)
        )
        rootfs_config = (
            rootfs_image.get("Config")
            if isinstance(rootfs_image, dict)
            else None
        )
        rootfs_labels = (
            rootfs_config.get("Labels")
            if isinstance(rootfs_config, dict)
            else None
        )
        rootfs_labels = rootfs_labels if isinstance(rootfs_labels, dict) else {}
        desired_boot_input = (
            str(desired_runtime.get("bootInputSha256") or "")
            if desired_runtime is not None
            else ""
        )
        rootfs_runtime_match = bool(
            rootfs_source_id
            and isinstance(rootfs_image, dict)
            and rootfs_image
            and rootfs_labels.get(_RUNTIME_SCHEMA_LABEL) == "1"
            and rootfs_labels.get(_RUNTIME_BOOT_INPUT_LABEL)
            == desired_boot_input
        )
        rootfs_google_match = bool(
            rootfs_runtime_match
            and (
                all(
                    rootfs_labels.get(key) == value
                    for key, value in spec.labels.items()
                )
                if spec is not None
                else not any(
                    key in rootfs_labels for key in self._google_label_values()
                )
            )
        )

        identity_ready = bool(
            desired_image_id
            and owned_container
            and container_identity.get("ok") is True
            and rootfs_runtime_match
            and rootfs_google_match
            and image_labels_match is True
            and container_labels_match is True
            and command_match is True
        )
        live: dict[str, Any] = {"ok": False, "checks": None, "error": None}
        effective_components: Optional[dict[str, Any]] = None
        if running:
            gate = self.google_services_bootstrap_gate(spec)
            if spec is not None and spec.provider == PROVIDER_MICROG:
                effective_components = gate.get("components")
                live = {
                    "ok": gate.get("ok") is True,
                    "checks": gate.get("checks"),
                    "error": gate.get("error"),
                }
            else:
                live = {
                    "ok": gate.get("ok") is True,
                    "checks": None,
                    "error": gate.get("error"),
                }

        configured = provider != PROVIDER_NONE
        ready = bool(
            configured
            and host_ready
            and binding_ok
            and identity_ready
            and running
            and live.get("ok") is True
        )
        if configured:
            runtime_state = "ready" if ready else (
                "failed" if running or error else "configured"
            )
            state = runtime_state
            ok = ready
            if not ready and error is None:
                error = "google_services_runtime_not_ready"
        else:
            clean = bool(
                not running
                or (
                    live.get("ok") is True
                    and (
                        not desired_image_id
                        or image_labels_match is True
                    )
                )
            )
            state = "running-clean" if running and clean else "disabled"
            ready = clean
            ok = clean
            runtime_state = "absent" if clean else "failed"
            if not clean:
                error = error or "unexpected_google_payload"
        if require_runtime and configured and not ready:
            ok = False

        offline_identity_seeded = bool(
            provider == PROVIDER_MICROG
            and running
            and self._offline_google_identity_seeded()
        )
        model = _pkg()._google_identity_capability_model(
            provider,
            runtime_state,
            offline_identity_seeded=offline_identity_seeded,
        )
        selected = f"./xenoid --instance {self.context.instance_name}"
        next_actions: list[str] = []
        if error == "google_services_release_retired":
            next_actions.append(
                "the configured Google services release is retired; create a new instance with "
                f"the microG production release ({MICROG_PLAY_RELEASE}); existing data is never migrated"
            )
        if configured and not host_ready and error != "google_services_release_retired":
            if provider == PROVIDER_MICROG:
                next_actions.append(
                    f"{selected} google-services import-mindthegapps "
                    f"<MindTheGapps-13.0.0-arm64-20231025_200931.zip> <release.x509.pem>"
                )
                next_actions.append(
                    f"{selected} google-services import-microg "
                    "<com.google.android.gms-250932030.apk> <com.google.android.gsf-8.apk>"
                )
            else:
                next_actions.append(
                    f"{selected} google-services import-mindthegapps "
                    f"<{release}.zip> <release.x509.pem>"
                )
        if configured and not running:
            next_actions.append(f"{selected} up")
        elif configured and not ready:
            next_actions.append(
                f"{selected} doctor --require-runtime"
            )
        return {
            **status,
            "ok": ok,
            "state": state,
            "hostReady": host_ready,
            "runtimeRequired": configured,
            "runtimeChecked": running,
            "ready": ready,
            "skipped": not running,
            "binding": _pkg().public_binding(binding),
            "runtimeIdentity": {
                "desiredImageSha256": desired_image_id or None,
                "containerImageSha256": container_image_id or None,
                "rootfsSourceImageSha256": rootfs_source_id or None,
                "desiredInputSha256": (
                    desired_runtime.get("inputSha256")
                    if desired_runtime is not None
                    else None
                ),
                "desiredBootInputSha256": (
                    desired_runtime.get("bootInputSha256")
                    if desired_runtime is not None
                    else None
                ),
                "containerInputSha256": container_identity.get(
                    "containerInputSha256"
                ),
                "containerBootInputSha256": container_identity.get(
                    "containerBootInputSha256"
                ),
                "imageMatch": container_identity.get("match"),
                "rootfsBootInputMatches": rootfs_runtime_match,
                "labelsMatch": (
                    image_labels_match is True
                    and container_labels_match is True
                    if owned_container and desired_image_id
                    else None
                ),
                "commandMatch": command_match,
                "skipped": not owned_container,
            },
            "live": live,
            "effectiveComponents": effective_components,
            **model,
            "googleIdentityMode": (
                "offline-seeded" if offline_identity_seeded else "provider-managed"
            ),
            "error": error,
            "nextActions": next_actions,
        }

    def reconcile_google(
        self,
        action: Any,
        fresh_bootstrap: bool = False,
    ) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        try:
            if name in {"none", "reuse", "inspect", "matching"}:
                status = self.google_services_status(require_runtime=True)
                return {**status, "skipped": True}
            spec = self.google_runtime_spec(
                "convergence-google",
                require_assets=True,
            )
            try:
                preflight = self._google_binding_preflight(spec)
                binding = self._begin_google_binding(spec, preflight)
            except GoogleServicesError as exc:
                if (
                    spec is None
                    or exc.code != "google_services_new_instance_required"
                ):
                    raise
                binding_store = _pkg().GoogleBindingStore(self.context, self.lease)
                storage = _pkg().StorageStateStore(self.context, self.lease).load()
                # If storage was freshly initialized and Google binding was never
                # created yet (e.g. first up interrupted before google_converged),
                # complete the fresh binding cleanly instead of permanently wedging.
                if (
                    binding_store.load() is not None
                    or not isinstance(storage, Mapping)
                    or storage.get("state") != "committed"
                    or storage.get("source") != "fresh"
                ):
                    raise
                binding = binding_store.pending(spec, "fresh")
            gate = self.google_services_bootstrap_gate(spec)
            rollback_result: Optional[dict[str, Any]] = None
            if gate.get("ok") is not True and self._should_auto_rollback_play_store(spec, gate):
                rollback_result = self.rollback_google_play_store()
                if (
                    rollback_result.get("ok") is True
                    and rollback_result.get("rolledBack") is True
                ):
                    gate = self.google_services_bootstrap_gate(spec)
            if gate.get("ok") is not True:
                if rollback_result is not None:
                    return {**gate, "storeRollback": rollback_result}
                return gate
            committed = self._commit_google_binding(binding)
            return {
                "ok": True,
                "binding": _pkg().public_binding(committed),
                "runtime": gate,
                **(
                    {"storeRollback": rollback_result}
                    if rollback_result is not None
                    else {}
                ),
            }
        except (GoogleServicesError, StorageError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "google_services_runtime_not_ready"),
            }

    def activate_google_online_checkin(
        self,
        *,
        previous_gsf_sha256: str,
        previous_advertising_sha256: str,
        timeout_sec: float = 60.0,
    ) -> dict[str, Any]:
        """Use the serialized daemon owner; never reset provider data from host scripts."""
        if self.cfg.google_services_provider != PROVIDER_MICROG:
            return {"ok": False, "error": "google_identity_rotation_unsupported"}
        result = self.daemon_client(timeout=75.0).google_identity_online_checkin(
            previous_gsf_sha256=previous_gsf_sha256,
            timeout_ms=int(timeout_sec * 1000),
            timeout=timeout_sec + 15.0,
        )
        empty_ad = hashlib.sha256(b"00000000-0000-0000-0000-000000000000").hexdigest()
        if (
            isinstance(result, Mapping)
            and result.get("ok") is True
            and result.get("offlineSeeded") is False
            and result.get("gsfAndroidIdPresent") is True
            and isinstance(result.get("gsfAndroidIdSha256"), str)
            and _SHA256_PATTERN.fullmatch(result["gsfAndroidIdSha256"]) is not None
            and result["gsfAndroidIdSha256"] != previous_gsf_sha256
            and isinstance(result.get("advertisingIdSha256"), str)
            and _SHA256_PATTERN.fullmatch(result["advertisingIdSha256"]) is not None
            and result["advertisingIdSha256"] not in {empty_ad, previous_advertising_sha256}
        ):
            return dict(result)
        return {"ok": False, "error": "google_online_checkin_failed"}
