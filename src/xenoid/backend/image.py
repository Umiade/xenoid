# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from contextlib import contextmanager
import re
import selectors
import shlex
import signal
import subprocess
from typing import Any, Iterator, Mapping, Optional

from ..archetypes import DEFAULT_ARCHETYPE, DeviceArchetype
from ..config import InstanceError, validate_image_reference
from ..google_services import GoogleServicesError, PROVIDER_NONE, ReleaseSpec
from ..runtime_image import RuntimeImageBuilder

from ._constants import (
    _RUNTIME_BASE_IMAGE_LABEL,
    _RUNTIME_BOOT_INPUT_LABEL,
    _RUNTIME_INPUT_LABEL,
    _RUNTIME_SCHEMA_LABEL,
    _SHA256_PATTERN,
    _pkg,
    _runtime_archetype,
)


class ImageMixin:
    def google_runtime_spec(
        self,
        purpose: str,
        *,
        require_assets: bool = True,
    ) -> Optional[ReleaseSpec]:
        return _pkg().resolve_google_runtime_spec(
            self.context,
            self.cfg,
            purpose,
            require_assets=require_assets,
            runtime_api=_runtime_archetype(self).api_level,
        )

    def _archetype(self) -> DeviceArchetype:
        return _runtime_archetype(self)

    def _runtime_image_builder(self) -> RuntimeImageBuilder:
        return _pkg().RuntimeImageBuilder(
            self.context.project_root,
            self.docker_base_cmd(),
            self.docker_env(),
            artifact_builder=_pkg().ArtifactBuilder(self.context.project_root, environment=self.docker_env()),
            runner=self._run_runtime_image_command,
            engine_lock=self._runtime_image_engine_lock,
            archetype=getattr(self.cfg, "device_archetype", DEFAULT_ARCHETYPE),
        )

    def _run_runtime_image_command(
        self,
        command: tuple[str, ...],
        *,
        env: Mapping[str, str],
        cwd: Optional[str],
        input: Optional[bytes] = None,
    ) -> subprocess.CompletedProcess[bytes]:
        timeout = _pkg().bounded_timeout(3600) or 3600
        bounded = _pkg().run_bounded(
            command,
            cwd=Path(cwd) if cwd is not None else self.context.project_root,
            env=env,
            input_bytes=input,
            deadline=_pkg().time.monotonic() + timeout,
            project_root=self.context.project_root,
        )
        return _pkg().subprocess.CompletedProcess(
            command,
            bounded.returncode
            if bounded.returncode is not None
            else (0 if bounded.ok else 1),
            bounded.stdout_tail.encode("utf-8", "replace"),
            bounded.stderr_tail.encode("utf-8", "replace"),
        )

    @contextmanager
    def _runtime_image_engine_lock(self, lock_name: str) -> Iterator[None]:
        if re.fullmatch(r"xenoid-runtime-image-[0-9a-f]{64}", lock_name) is None:
            raise InstanceError(
                "runtime_image_lock_invalid",
                "runtime image publication lock name is invalid",
            )
        script = (
            "set -eu; "
            'p="/run/lock/$1.lock"; '
            'if [ ! -e "$p" ]; then umask 077; : >"$p"; fi; '
            'test ! -L "$p"; chown 0:0 "$p"; chmod 0600 "$p"; '
            "exec flock -x \"$p\" sh -c "
            "'( printf \"XENOID_LOCKED\\n\" ); cat >/dev/null'"
        )
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            remote_command = shlex.join(
                [
                    "sudo",
                    "-n",
                    "sh",
                    "-c",
                    script,
                    "xenoid-runtime-image-lock",
                    lock_name,
                ]
            )
            command = [*ssh_cmd, remote_command]
        elif self.should_use_colima():
            command = self._colima_ssh_command(
                "sudo", "-n", "sh", "-c", script,
                "xenoid-runtime-image-lock", lock_name,
            )
        else:
            command = [
                "sudo",
                "-n",
                "sh",
                "-c",
                script,
                "xenoid-runtime-image-lock",
                lock_name,
            ]
        process = _pkg().subprocess.Popen(
            command,
            stdin=_pkg().subprocess.PIPE,
            stdout=_pkg().subprocess.PIPE,
            stderr=_pkg().subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self.docker_env(),
            start_new_session=True,
        )
        acquired = False
        selector = selectors.DefaultSelector()
        try:
            if process.stdout is None or process.stderr is None:
                raise InstanceError(
                    "runtime_image_lock_failed",
                    "runtime image publication lock process is unavailable",
                )
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            wait_seconds = _pkg().bounded_timeout(120.0) or 120.0
            deadline = _pkg().time.monotonic() + max(0.001, wait_seconds)
            diagnostic = ""
            while _pkg().time.monotonic() < deadline:
                remaining = deadline - _pkg().time.monotonic()
                events = selector.select(min(remaining, 1.0))
                for key, _ in events:
                    line = key.fileobj.readline()
                    if key.fileobj is process.stdout and line == "XENOID_LOCKED\n":
                        acquired = True
                        break
                    if key.fileobj is process.stderr and line:
                        diagnostic = (diagnostic + line)[-1024:]
                if acquired:
                    break
                if process.poll() is not None:
                    break
            if not acquired and process.poll() is not None:
                remainder = process.stdout.read(4097)
                if len(remainder) <= 4096 and "XENOID_LOCKED\n" in remainder.splitlines(keepends=True):
                    acquired = True
            if not acquired:
                raise InstanceError(
                    "runtime_image_lock_timeout"
                    if process.poll() is None
                    else "runtime_image_lock_failed",
                    "engine-host runtime image publication lock is unavailable",
                )
            yield
            if process.poll() is not None:
                raise InstanceError(
                    "runtime_image_lock_lost",
                    "engine-host runtime image publication lock was lost",
                )
        finally:
            selector.close()
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    _pkg().os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        _pkg().os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()

    def runtime_image_input_record(
        self,
        base_image: Optional[str] = None,
        configured_tag: Optional[str] = None,
        *,
        spec: Optional[ReleaseSpec] = None,
    ) -> dict[str, Any]:
        selected_spec = (
            self.google_runtime_spec("runtime-image-input", require_assets=True)
            if spec is None
            else spec
        )
        selected_base = validate_image_reference(
            base_image or self.base_image_for_build()
        )
        selected_tag = validate_image_reference(
            configured_tag or self.cfg.runtime_image_tag,
            require_tag=True,
            allow_digest=False,
        )
        return self._runtime_image_builder().input_record(
            selected_base,
            configured_tag=selected_tag,
            google_spec=selected_spec,
        )

    def selected_runtime_image(
        self,
        *,
        refresh: bool = False,
        spec: Optional[ReleaseSpec] = None,
    ) -> dict[str, Any]:
        if self._selected_runtime_image is not None and not refresh:
            return dict(self._selected_runtime_image)
        desired = self.runtime_image_input_record(spec=spec)
        builder = self._runtime_image_builder()
        input_sha256 = str(desired.get("inputSha256") or "")
        boot_input_sha256 = str(desired.get("bootInputSha256") or "")
        base_image_id = str(desired.get("baseImageId") or "")
        record = builder.lookup(input_sha256)
        exact_match = record is not None
        if record is None and boot_input_sha256:
            record = builder.lookup_boot_compatible(
                boot_input_sha256,
                base_image_id=base_image_id or None,
            )
        if record is None:
            raise InstanceError(
                "runtime_image_required",
                "verified content-addressed runtime image is unavailable",
            )
        required_keys = (
            ("inputSha256", "bootInputSha256", "derivedTag", "baseImageId")
            if exact_match
            else ("bootInputSha256", "baseImageId")
        )
        for key in required_keys:
            if record.get(key) != desired.get(key):
                raise InstanceError(
                    "runtime_image_record_invalid",
                    "runtime image record does not match current inputs",
                )
        image, inspect = self._inspect_docker_object(
            "image",
            str(record.get("derivedTag") or ""),
        )
        config = image.get("Config") if isinstance(image, dict) else None
        labels = config.get("Labels") if isinstance(config, dict) else None
        labels = labels if isinstance(labels, dict) else {}
        expected_labels = {
            _RUNTIME_SCHEMA_LABEL: "1",
            _RUNTIME_INPUT_LABEL: str(record.get("inputSha256") or ""),
            _RUNTIME_BOOT_INPUT_LABEL: str(record.get("bootInputSha256") or ""),
            _RUNTIME_BASE_IMAGE_LABEL: str(record.get("baseImageId") or ""),
        }
        if (
            not isinstance(image, dict)
            or not image
            or inspect.returncode != 0
            or str(image.get("Id") or "") != str(record.get("imageId") or "")
            or str(image.get("Architecture") or "") not in {"arm64", "aarch64"}
            or any(
                labels.get(key) != value
                for key, value in expected_labels.items()
            )
        ):
            raise InstanceError(
                "runtime_image_record_invalid",
                "published runtime image does not match its verified record",
            )
        self._selected_runtime_image = dict(record)
        return dict(record)

    def ensure_runtime_image(
        self,
        base_image: Optional[str] = None,
        configured_tag: Optional[str] = None,
        *,
        spec: Optional[ReleaseSpec] = None,
        expected_input_sha256: Optional[str] = None,
        expected_boot_input_sha256: Optional[str] = None,
        deadline: Optional[float] = None,
        cancelled: Any = None,
    ) -> dict[str, Any]:
        for expected in (expected_input_sha256, expected_boot_input_sha256):
            if expected is not None and _SHA256_PATTERN.fullmatch(expected) is None:
                return {
                    "ok": False,
                    "error": "convergence_state_conflict",
                    "message": "journaled runtime image digest is invalid",
                }
        try:
            selected_spec = (
                self.google_runtime_spec(
                    "runtime-image-build",
                    require_assets=True,
                )
                if spec is None
                else spec
            )
            selected_base = validate_image_reference(
                base_image or self.base_image_for_build()
            )
            selected_tag = validate_image_reference(
                configured_tag or self.cfg.runtime_image_tag,
                require_tag=True,
                allow_digest=False,
            )
            record = self._runtime_image_builder().ensure(
                selected_base,
                selected_tag,
                selected_spec,
                deadline=deadline,
                cancelled=cancelled,
            )
        except (
            GoogleServicesError,
            InstanceError,
            OSError,
            RuntimeError,
            ValueError,
        ) as exc:
            result = {
                "ok": False,
                "error": getattr(exc, "code", "runtime_image_build_failed"),
                "message": str(exc),
            }
            destination = getattr(exc, "payload_destination", None)
            if destination:
                result["payloadDestination"] = destination
            return result
        if (
            expected_input_sha256 is not None
            and record.get("inputSha256") != expected_input_sha256
            or expected_boot_input_sha256 is not None
            and record.get("bootInputSha256") != expected_boot_input_sha256
        ):
            return {
                "ok": False,
                "error": "convergence_inputs_changed",
                "message": "runtime image inputs changed before publication",
            }
        if base_image is None and configured_tag is None:
            self._selected_runtime_image = dict(record)
        return {"ok": True, **record}

    def effective_image(self) -> str:
        return str(self.selected_runtime_image()["derivedTag"])

    @staticmethod
    def _runtime_record_seed_contract(
        record: Mapping[str, Any],
    ) -> Optional[dict[str, Any]]:
        direct = record.get("daemonSeedContract")
        if isinstance(direct, dict):
            return dict(direct)
        inputs = record.get("inputs")
        nested = inputs.get("daemonSeedContract") if isinstance(inputs, dict) else None
        return dict(nested) if isinstance(nested, dict) else None

    @staticmethod
    def _runtime_seed_incompatibility(
        current: Mapping[str, Any],
        desired: Mapping[str, Any],
    ) -> Optional[str]:
        current_seed = _pkg().RuntimeManager._runtime_record_seed_contract(current)
        desired_seed = _pkg().RuntimeManager._runtime_record_seed_contract(desired)
        if current_seed is None or desired_seed is None:
            return "runtime_image_record_invalid"
        for key in ("packageName", "sharedUserId", "signingLineageSha256"):
            if current_seed.get(key) != desired_seed.get(key):
                return "daemon_seed_contract_incompatible"
        try:
            current_version = int(current_seed["versionCode"])
            desired_version = int(desired_seed["versionCode"])
        except (KeyError, TypeError, ValueError):
            return "runtime_image_record_invalid"
        if desired_version < current_version:
            return "daemon_seed_version_downgrade"
        return None

    def _daemon_live_update_matches(
        self,
        desired: Mapping[str, Any],
    ) -> dict[str, Any]:
        seed = self._runtime_record_seed_contract(desired)
        if seed is None:
            return {"ok": False, "error": "runtime_image_record_invalid"}
        package_name = str(seed.get("packageName") or "")
        apk_sha256 = str(seed.get("apkSha256") or "")
        try:
            desired_version = int(seed["versionCode"])
        except (KeyError, TypeError, ValueError):
            desired_version = -1
        if (
            package_name != "dev.xenoid.daemon"
            or re.fullmatch(r"[0-9a-f]{64}", apk_sha256) is None
            or desired_version < 0
        ):
            return {"ok": False, "error": "runtime_image_record_invalid"}
        package_path = self.adb(
            ["shell", "pm", "path", package_name],
            timeout=15,
        )
        paths = [
            line.removeprefix("package:").strip()
            for line in str(package_path.get("stdout") or "").splitlines()
            if line.startswith("package:/")
        ]
        if package_path.get("ok") is not True or len(paths) != 1:
            return {"ok": False, "error": "daemon_live_identity_unavailable"}
        digest = self.docker_exec(["sha256sum", paths[0]], timeout=15)
        digest_value = str(digest.get("stdout") or "").split(maxsplit=1)
        if (
            digest.get("ok") is not True
            or not digest_value
            or digest_value[0] != apk_sha256
        ):
            return {"ok": False, "error": "daemon_apk_digest_mismatch"}
        package = self.adb(
            ["shell", "dumpsys", "package", package_name],
            timeout=20,
        )
        output = str(package.get("stdout") or "")
        package_match = re.search(
            rf"^\s*Package \[{re.escape(package_name)}\]",
            output,
            flags=re.MULTILINE,
        )
        version_match = re.search(r"\bversionCode=([0-9]+)\b", output)
        shared_user = seed.get("sharedUserId")
        if shared_user is None:
            shared_user_match = re.search(
                r"^\s*sharedUserId=(?!null\b)\S+",
                output,
                flags=re.MULTILINE,
            ) is None
        else:
            shared = re.escape(str(shared_user))
            shared_user_match = bool(
                re.search(
                    rf"^\s*sharedUserId={shared}\s*$",
                    output,
                    flags=re.MULTILINE,
                )
                or re.search(
                    rf"^\s*sharedUser=.*\b{shared}(?:/|\b)",
                    output,
                    flags=re.MULTILINE,
                )
            )
        installed_version = int(version_match.group(1)) if version_match else -1
        ok = bool(
            package.get("ok") is True
            and package_match
            and installed_version == desired_version
            and shared_user_match
        )
        return {
            "ok": ok,
            "apkSha256": apk_sha256 if ok else None,
            "versionCode": installed_version if installed_version >= 0 else None,
            "packageName": package_name,
            "sharedUserIdMatches": shared_user_match,
            "signingLineageMatches": ok,
            **({} if ok else {"error": "daemon_seed_contract_incompatible"}),
        }

    def _container_effective_image_identity(
        self,
        container: Mapping[str, Any],
        *,
        desired_runtime: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        if isinstance(desired_runtime, Mapping) and desired_runtime.get("imageId"):
            desired = dict(desired_runtime)
        else:
            try:
                desired = self.selected_runtime_image()
            except (GoogleServicesError, InstanceError, OSError, RuntimeError, ValueError) as exc:
                return {
                    "ok": False,
                    "error": getattr(exc, "code", "runtime_image_record_invalid"),
                    "message": str(exc),
                }
        desired_id = str(desired.get("imageId") or "")
        container_id = str(container.get("Image") or "")
        result: dict[str, Any] = {
            "ok": False,
            "match": "mismatch",
            "containerImageSha256": container_id or None,
            "desiredImageSha256": desired_id or None,
            "containerInputSha256": None,
            "desiredInputSha256": desired.get("inputSha256"),
            "containerBootInputSha256": None,
            "desiredBootInputSha256": desired.get("bootInputSha256"),
        }
        if not desired_id or not container_id:
            result["error"] = "runtime_image_record_invalid"
            return result
        if container_id == desired_id:
            result.update(
                {
                    "ok": True,
                    "match": "exact",
                    "containerInputSha256": desired.get("inputSha256"),
                    "containerBootInputSha256": desired.get("bootInputSha256"),
                }
            )
            return result
        current_image, inspect = self._inspect_docker_object("image", container_id)
        config = (
            current_image.get("Config")
            if isinstance(current_image, dict)
            else None
        )
        labels = config.get("Labels") if isinstance(config, dict) else None
        labels = labels if isinstance(labels, dict) else {}
        current_input = str(labels.get(_RUNTIME_INPUT_LABEL) or "")
        current_boot = str(labels.get(_RUNTIME_BOOT_INPUT_LABEL) or "")
        result.update(
            {
                "returncode": inspect.returncode,
                "containerInputSha256": current_input or None,
                "containerBootInputSha256": current_boot or None,
            }
        )
        if (
            not isinstance(current_image, dict)
            or not current_image
            or labels.get(_RUNTIME_SCHEMA_LABEL) != "1"
            or re.fullmatch(r"[0-9a-f]{64}", current_input) is None
            or re.fullmatch(r"[0-9a-f]{64}", current_boot) is None
        ):
            result["error"] = "runtime_image_identity_invalid"
            return result
        current_record = self._runtime_image_builder().lookup(current_input)
        if current_record is None:
            result["error"] = "runtime_image_record_invalid"
            return result
        expected_current_labels = current_record.get("labels")
        if (
            current_record.get("imageId") != container_id
            or not isinstance(expected_current_labels, dict)
            or any(
                labels.get(key) != value
                for key, value in expected_current_labels.items()
            )
            or str(current_image.get("Architecture") or "")
            not in {"arm64", "aarch64"}
        ):
            result["error"] = "runtime_image_identity_invalid"
            return result
        incompatibility = self._runtime_seed_incompatibility(
            current_record,
            desired,
        )
        if incompatibility is not None:
            result["error"] = incompatibility
            return result
        if current_boot != desired.get("bootInputSha256"):
            result["error"] = "runtime_boot_input_mismatch"
            return result
        live = self._daemon_live_update_matches(desired)
        result["daemonLiveIdentity"] = live
        if live.get("ok") is not True:
            result["error"] = live.get(
                "error",
                "daemon_seed_contract_incompatible",
            )
            return result
        result.update({"ok": True, "match": "daemon-only"})
        return result

    def _select_convergence_image(
        self,
        image_record: Optional[Mapping[str, Any]],
    ) -> dict[str, Any]:
        if image_record is None:
            return self.selected_runtime_image()
        record = dict(image_record)
        if not all(
            isinstance(record.get(key), str) and record.get(key)
            for key in ("derivedTag", "imageId", "baseImageId")
        ):
            input_sha = record.get("inputSha256")
            boot_sha = record.get("bootInputSha256")
            if (
                not isinstance(input_sha, str)
                or _SHA256_PATTERN.fullmatch(input_sha) is None
                or not isinstance(boot_sha, str)
                or _SHA256_PATTERN.fullmatch(boot_sha) is None
            ):
                raise InstanceError(
                    "runtime_image_record_invalid",
                    "journaled runtime image identity is invalid",
                )
            resolved = self._runtime_image_builder().lookup(input_sha)
            if (
                not isinstance(resolved, Mapping)
                or resolved.get("bootInputSha256") != boot_sha
            ):
                raise InstanceError(
                    "runtime_image_record_invalid",
                    "journaled runtime image record is unavailable",
                )
            record = dict(resolved)
        required = (
            "inputSha256",
            "bootInputSha256",
            "derivedTag",
            "imageId",
            "baseImageId",
        )
        if (
            any(not isinstance(record.get(key), str) or not record[key] for key in required)
            or _SHA256_PATTERN.fullmatch(str(record["inputSha256"])) is None
            or _SHA256_PATTERN.fullmatch(str(record["bootInputSha256"])) is None
            or not str(record["imageId"]).startswith("sha256:")
            or not str(record["baseImageId"]).startswith("sha256:")
        ):
            raise InstanceError(
                "runtime_image_record_invalid",
                "journaled runtime image record is invalid",
            )
        validate_image_reference(
            str(record["derivedTag"]),
            require_tag=True,
            allow_digest=False,
        )
        image, inspected = self._inspect_docker_object(
            "image",
            str(record["derivedTag"]),
        )
        config = image.get("Config") if isinstance(image, Mapping) else None
        labels = config.get("Labels") if isinstance(config, Mapping) else None
        expected_labels = {
            _RUNTIME_SCHEMA_LABEL: "1",
            _RUNTIME_INPUT_LABEL: str(record["inputSha256"]),
            _RUNTIME_BOOT_INPUT_LABEL: str(record["bootInputSha256"]),
            _RUNTIME_BASE_IMAGE_LABEL: str(record["baseImageId"]),
        }
        if (
            inspected.returncode != 0
            or not isinstance(image, Mapping)
            or image.get("Id") != record["imageId"]
            or image.get("Architecture") not in {"arm64", "aarch64"}
            or not isinstance(labels, Mapping)
            or any(labels.get(key) != value for key, value in expected_labels.items())
        ):
            raise InstanceError(
                "runtime_image_record_invalid",
                "journaled runtime image no longer matches the engine",
            )
        self._selected_runtime_image = record
        return dict(record)

    def base_image_for_build(self) -> str:
        """Return the configured 64-bit Android 13 base image."""
        return self.cfg.image

    def make_runtime_context(
        self,
        image: Optional[str] = None,
        *,
        output: Optional[Path] = None,
        spec: Optional[ReleaseSpec] = None,
    ) -> dict[str, Any]:
        try:
            selected_spec = (
                self.google_runtime_spec("runtime-context", require_assets=True)
                if spec is None
                else spec
            )
            context = self._runtime_image_builder().materialize_context(
                image or self.base_image_for_build(),
                selected_spec,
                output,
            )
        except (GoogleServicesError, InstanceError, OSError, RuntimeError, ValueError) as exc:
            result = {
                "ok": False,
                "error": getattr(exc, "code", "runtime_context_generation_failed"),
                "message": str(exc),
            }
            destination = getattr(exc, "payload_destination", None)
            if destination:
                result["payloadDestination"] = destination
            return result
        return {
            "ok": True,
            **context,
            "context": context["contextPath"],
            "googleServices": (
                selected_spec.public_dict()
                if selected_spec is not None
                else {"provider": PROVIDER_NONE, "release": PROVIDER_NONE}
            ),
        }

    def ensure_rootfs_images(self) -> dict[str, Any]:
        """Converge rootfs while preserving the committed instance data image."""
        return self.ensure_instance_storage()
