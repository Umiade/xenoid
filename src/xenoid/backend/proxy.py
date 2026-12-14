# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import base64
import hashlib
import json
import re
import secrets
import selectors
import signal
import stat
import subprocess
from typing import Any, Mapping, Optional

from ..config import InstanceError
from ..daemon_client import PROXY_MAX_SOURCE_BYTES
from ..storage import StorageError

from ._constants import _pkg


class ProxyMixin:
    def _capture_proxy_desired_for_update(self) -> dict[str, Any]:
        """Keep credential-bearing desired state only in memory across an APK update."""
        if self._pending_proxy_restore is not None:
            return {"ok": True, "captured": True, "configured": True}
        try:
            client = self.daemon_client(timeout=2.0)
            bootstrap = client.bootstrap_status(timeout=2.0)
        except Exception:
            return {"ok": True, "captured": False, "configured": False}
        components = bootstrap.get("components") if isinstance(bootstrap, dict) else None
        proxy = components.get("proxy") if isinstance(components, dict) else None
        if not isinstance(proxy, dict) or proxy.get("ok") is not True:
            return {"ok": True, "captured": False, "configured": False}
        try:
            exported = client.proxy_export()
        except Exception:
            exported = {"ok": False}
        if not isinstance(exported, dict) or exported.get("ok") is not True:
            if isinstance(exported, dict) and exported.get("httpStatus") == 404:
                return {"ok": True, "captured": False, "configured": False}
            return self._proxy_failure("proxy_state_backup_failed")
        instance_id = exported.get("instanceId")
        source = exported.get("source")
        enabled = exported.get("enabled")
        if instance_id not in ("", self.context.instance_id) or not isinstance(enabled, bool):
            return self._proxy_failure("proxy_state_backup_failed")
        if source is None:
            return {"ok": True, "captured": True, "configured": False}
        if not isinstance(source, dict):
            return self._proxy_failure("proxy_state_backup_failed")
        kind = source.get("kind")
        value = source.get("value")
        selected_node = source.get("selectedNode")
        udp_allowed = source.get("udpAllowed")
        allow_insecure_http = source.get("allowInsecureHttp")
        ipv6_allowed = source.get("ipv6Allowed")
        if (
            kind not in {"endpoint", "uri_list", "clash", "subscription"}
            or not isinstance(value, str)
            or not isinstance(selected_node, str)
            or not isinstance(udp_allowed, bool)
            or not isinstance(allow_insecure_http, bool)
            or not isinstance(ipv6_allowed, bool)
        ):
            return self._proxy_failure("proxy_state_backup_failed")
        try:
            if len(value.encode("utf-8")) > PROXY_MAX_SOURCE_BYTES:
                return self._proxy_failure("proxy_state_backup_failed")
        except UnicodeError:
            return self._proxy_failure("proxy_state_backup_failed")
        self._pending_proxy_restore = (
            kind,
            bytearray(value.encode("utf-8")),
            enabled,
            selected_node,
            udp_allowed,
            allow_insecure_http,
            ipv6_allowed,
        )
        return {"ok": True, "captured": True, "configured": True}

    def _discard_pending_proxy_restore(self) -> None:
        pending = self._pending_proxy_restore
        self._pending_proxy_restore = None
        if pending is None:
            return
        source = pending[1]
        for index in range(len(source)):
            source[index] = 0

    def discard_convergence_secrets(self) -> dict[str, Any]:
        """Zeroize command-scoped proxy material after failure or cancellation."""
        retained = self._pending_proxy_restore is not None
        self._discard_pending_proxy_restore()
        return {"ok": True, "discarded": retained}

    def _restore_proxy_desired_after_update(self, controller: Any) -> dict[str, Any]:
        pending = self._pending_proxy_restore
        if pending is None:
            return {"ok": True, "restored": False}
        self._pending_proxy_restore = None
        kind, source, enabled, selected_node, udp_allowed, allow_insecure_http, ipv6_allowed = pending
        try:
            try:
                value = source.decode("utf-8", "strict")
            except UnicodeError:
                return self._proxy_failure("proxy_state_restore_failed")
            restored = controller.set_source(
                kind,
                value,
                enabled,
                selected_node=selected_node,
                udp_allowed=udp_allowed,
                allow_insecure_http=allow_insecure_http,
                ipv6_allowed=ipv6_allowed,
            )
            if not isinstance(restored, dict) or restored.get("ok") is not True:
                return self._proxy_failure("proxy_state_restore_failed")
            return {"ok": True, "restored": True}
        finally:
            for index in range(len(source)):
                source[index] = 0

    def reconcile_proxy_desired(self) -> dict[str, Any]:
        """Converge this instance's daemon desired state before runtime acceptance."""
        try:
            from ..proxy_controller import ProxyController

            client = self.daemon_client()
            controller = ProxyController(
                self.context,
                self.cfg,
                self.lease,
                self,
                client,
            )
            status = client.proxy_status()
            if status.get("stateReadable") is False:
                code = status.get("stateError")
                return self._proxy_failure(
                    code if isinstance(code, str) else "proxy_state_invalid"
                )
            restored = self._restore_proxy_desired_after_update(controller)
            if restored.get("ok") is not True:
                return restored
            return controller.reconcile_desired()
        except InstanceError as exc:
            return {"ok": False, "code": exc.code, "error": exc.code}
        except Exception:
            return {
                "ok": False,
                "code": "proxy_reconcile_failed",
                "error": "proxy_reconcile_failed",
            }

    def quarantine_proxy_for_lifecycle(
        self,
        expected_data_uuid: Optional[str] = None,
        operation_id: Optional[str] = None,
        *,
        deadline: Optional[float] = None,
    ) -> dict[str, Any]:
        """Install the fail-closed guard and bind its proof to persistent data."""
        if operation_id is not None and re.fullmatch(r"[0-9a-f]{32}", operation_id) is None:
            return self._proxy_failure("convergence_operation_invalid")
        try:
            storage = _pkg().StorageStateStore(self.context, self.lease).load()
            observed_uuid = (
                str(storage.get("filesystemUuid") or "")
                if isinstance(storage, dict) and storage.get("state") == "committed"
                else ""
            )
            if expected_data_uuid is not None and observed_uuid != expected_data_uuid:
                return self._proxy_failure("storage_identity_mismatch")
            retry_until = _pkg().time.monotonic() + 10.0
            if isinstance(deadline, (int, float)):
                retry_until = min(retry_until, float(deadline))
            while True:
                try:
                    prerequisite = self.proxy_prerequisite(
                        allow_stopped=True
                    )
                except InstanceError as exc:
                    if (
                        exc.code != "runtime_identity_mismatch"
                        or _pkg().time.monotonic() >= retry_until
                    ):
                        raise
                    _pkg().time.sleep(0.1)
                    continue
                if (
                    prerequisite.get("ok") is True
                    or prerequisite.get("code")
                    != "runtime_identity_mismatch"
                    or _pkg().time.monotonic() >= retry_until
                ):
                    break
                _pkg().time.sleep(0.1)
            if prerequisite.get("ok") is not True:
                return prerequisite
            result = self.proxy_quarantine()
        except StorageError as exc:
            return self._proxy_failure(exc.code)
        except InstanceError as exc:
            return self._proxy_failure(exc.code)
        except Exception:
            return self._proxy_failure("engine_unavailable")
        if not isinstance(result, dict):
            return self._proxy_failure("engine_response_invalid")
        if result.get("ok") is True:
            return {
                **result,
                "dataUuid": observed_uuid or None,
                **(
                    {"operationId": operation_id}
                    if operation_id is not None
                    else {}
                ),
            }
        code = result.get("code") or result.get("error")
        if not isinstance(code, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) is None:
            code = "engine_unavailable"
        return self._proxy_failure(code)

    @staticmethod
    def _proxy_failure(code: str) -> dict[str, Any]:
        if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code or "") is None:
            code = "engine_unavailable"
        return {"ok": False, "code": code, "error": code}

    @staticmethod
    def _proxy_json_document(text: str) -> Any:
        def exact_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = value
            return result

        return json.loads(text, object_pairs_hook=exact_object)

    @property
    def _proxy_manifest_path(self) -> str:
        return f"{self._proxy_runtime_path}/manifest.json"

    @property
    def _proxy_state_path(self) -> str:
        return f"/var/lib/xenoid/proxy/instances/{self.context.instance_id}"

    @property
    def _proxy_runtime_path(self) -> str:
        return f"/run/xenoid/proxy/{self.context.resource_tag}"

    @property
    def _proxy_installed_helper(self) -> str:
        return "/usr/libexec/xenoid-proxy-engine.py"

    def _proxy_transport_prefix(self) -> list[str]:
        endpoint = self.docker_endpoint_host()
        if (self.cfg.docker_context or "").strip() and not endpoint:
            raise InstanceError("resource_conflict", "Docker engine host transport is unavailable")
        if endpoint.startswith("tcp://"):
            raise InstanceError("resource_conflict", "proxy engine access requires a local or SSH Docker host")
        if endpoint.startswith("ssh://"):
            from urllib.parse import urlparse

            parsed = urlparse(endpoint)
            if (
                parsed.scheme != "ssh"
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or parsed.path not in {"", "/"}
                or not parsed.hostname
                or re.fullmatch(r"[A-Za-z0-9_.:-]+", parsed.hostname) is None
                or (
                    parsed.username is not None
                    and re.fullmatch(r"[A-Za-z0-9_.-]+", parsed.username) is None
                )
            ):
                raise InstanceError("resource_conflict", "SSH Docker engine identity is invalid")
            ssh = _pkg().which("ssh")
            if ssh is None:
                raise InstanceError("engine_unavailable", "SSH transport is unavailable")
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            target = f"{parsed.username}@{host}" if parsed.username else host
            prefix = [ssh, "-T", "-o", "BatchMode=yes"]
            if parsed.port is not None:
                prefix.extend(["-p", str(parsed.port)])
            return [*prefix, target, "sudo", "-n", "--"]
        if self.should_use_colima():
            colima = _pkg().which("colima")
            if colima is None:
                raise InstanceError("engine_unavailable", "Colima host transport is unavailable")
            return self._colima_ssh_command("sudo", "-n", "--")
        if endpoint and not endpoint.startswith("unix://"):
            raise InstanceError("resource_conflict", "proxy engine access requires a local or SSH Docker host")
        if _pkg().host_info().get("system") != "Linux":
            raise InstanceError("resource_conflict", "native proxy engine access requires Linux")
        sudo = _pkg().which("sudo")
        if sudo is None:
            raise InstanceError("engine_unavailable", "root proxy engine transport is unavailable")
        return [sudo, "-n", "--"]

    def _proxy_process(
        self,
        argv: list[str],
        *,
        payload: Optional[bytes | bytearray] = None,
        stdin_file: Any = None,
        timeout: int = 120,
        output_limit: int = 8192,
    ) -> tuple[int, bytes]:
        if payload is not None and stdin_file is not None:
            raise InstanceError("internal_contract_error", "proxy transport received conflicting input")
        if (
            not argv
            or timeout <= 0
            or output_limit <= 0
            or any(
                not isinstance(argument, str)
                or not argument
                or any(character in argument for character in ("\0", "\n", "\r"))
                for argument in argv
            )
        ):
            raise InstanceError("internal_contract_error", "proxy transport command is invalid")
        proc: Optional[subprocess.Popen[bytes]] = None
        selector = selectors.DefaultSelector()
        stdout = bytearray()
        stderr_size = 0
        input_view = memoryview(payload) if payload is not None else None
        input_offset = 0
        effective_timeout = _pkg().bounded_timeout(timeout)
        if effective_timeout is None:
            effective_timeout = float(timeout)
        deadline = _pkg().time.monotonic() + effective_timeout
        try:
            proc = _pkg().subprocess.Popen(
                argv,
                stdin=(
                    _pkg().subprocess.PIPE
                    if input_view is not None
                    else stdin_file if stdin_file is not None else _pkg().subprocess.DEVNULL
                ),
                stdout=_pkg().subprocess.PIPE,
                stderr=_pkg().subprocess.PIPE,
                start_new_session=True,
            )
            if proc.stdout is None or proc.stderr is None:
                raise OSError("proxy transport pipes unavailable")
            _pkg().os.set_blocking(proc.stdout.fileno(), False)
            _pkg().os.set_blocking(proc.stderr.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            if input_view is not None:
                if proc.stdin is None:
                    raise OSError("proxy transport input unavailable")
                if len(input_view):
                    _pkg().os.set_blocking(proc.stdin.fileno(), False)
                    selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
                else:
                    proc.stdin.close()
            while selector.get_map():
                remaining = deadline - _pkg().time.monotonic()
                if remaining <= 0:
                    raise _pkg().subprocess.TimeoutExpired(argv, effective_timeout)
                events = selector.select(remaining)
                if not events:
                    raise _pkg().subprocess.TimeoutExpired(argv, effective_timeout)
                for key, _ in events:
                    stream = key.fileobj
                    if key.data == "stdin":
                        try:
                            written = _pkg().os.write(
                                stream.fileno(),
                                input_view[input_offset : input_offset + 65536],
                            )
                        except BrokenPipeError:
                            written = 0
                            input_offset = len(input_view)
                        else:
                            input_offset += written
                        if input_offset == len(input_view):
                            selector.unregister(stream)
                            stream.close()
                        continue
                    try:
                        chunk = _pkg().os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    if key.data == "stdout":
                        if len(stdout) + len(chunk) > output_limit:
                            raise InstanceError("engine_response_invalid", "proxy engine response exceeded its bound")
                        stdout.extend(chunk)
                    else:
                        stderr_size += len(chunk)
                        if stderr_size > output_limit:
                            raise InstanceError("engine_response_invalid", "proxy engine response exceeded its bound")
            remaining = deadline - _pkg().time.monotonic()
            if remaining <= 0:
                raise _pkg().subprocess.TimeoutExpired(argv, effective_timeout)
            returncode = proc.wait(timeout=remaining)
        except InstanceError:
            raise
        except (OSError, subprocess.SubprocessError) as exc:
            raise InstanceError("engine_unavailable", "proxy engine transport failed") from exc
        finally:
            selector.close()
            if proc is not None:
                if proc.poll() is None:
                    try:
                        _pkg().os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            if input_view is not None:
                input_view.release()
        return returncode, bytes(stdout)

    def _proxy_root_process(
        self,
        arguments: list[str],
        *,
        payload: Optional[bytes | bytearray] = None,
        stdin_file: Any = None,
        timeout: int = 120,
        output_limit: int = 8192,
    ) -> tuple[int, bytes]:
        return self._proxy_process(
            [*self._proxy_transport_prefix(), *arguments],
            payload=payload,
            stdin_file=stdin_file,
            timeout=timeout,
            output_limit=output_limit,
        )

    def _proxy_root_json(
        self,
        action: str,
        *,
        helper: Optional[str] = None,
        timeout: int = 120,
    ) -> dict[str, Any]:
        returncode, output = self._proxy_root_process(
            [helper or self._proxy_installed_helper, action, "--manifest", self._proxy_manifest_path],
            timeout=timeout,
            output_limit=65536 if action == "status" else 8192,
        )
        try:
            text = output.decode("ascii", "strict")
            body = text[:-1]
            if (
                not text.endswith("\n")
                or text.count("\n") != 1
                or not body
                or body.strip() != body
                or "\r" in body
            ):
                raise ValueError
            response = self._proxy_json_document(body)
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            return self._proxy_failure("engine_response_invalid")
        if not isinstance(response, dict):
            return self._proxy_failure("engine_response_invalid")
        if returncode != 0:
            if (
                set(response) == {"ok", "error"}
                and response.get("ok") is False
                and isinstance(response.get("error"), str)
            ):
                return self._proxy_failure(response["error"])
            return self._proxy_failure("engine_unavailable")
        if response == {"ok": True}:
            return response
        if (
            action == "check-control"
            and set(response) == {"ok", "controlDigest"}
            and response.get("ok") is True
            and isinstance(response.get("controlDigest"), str)
            and re.fullmatch(r"[0-9a-f]{64}", response["controlDigest"]) is not None
        ):
            return response
        if action in {"quarantine", "cleanup"} and response == {"notPrepared": True, "ok": True}:
            return response
        if action == "status" and self._proxy_valid_status(response):
            return response
        return self._proxy_failure("engine_response_invalid")

    @staticmethod
    def _proxy_valid_status(response: dict[str, Any]) -> bool:
        capabilities = response.get("capabilities")
        counters = response.get("counters")
        counter_keys = {
            "ingress", "proxyUplink", "egress",
            "ingressBytes", "proxyUplinkBytes", "egressBytes",
        }
        counter_keys.update(
            f"v{family}{capability}{stage}"
            for family in ("4", "6")
            for capability in ("Dns", "Tcp", "Udp")
            for stage in ("Ingress", "Uplink", "Egress")
        )
        return (
            set(response)
            == {
                "ok", "instanceId", "resourceTag", "runtimeEpoch", "generation",
                "manifestDigest", "phase", "structuralApplied", "dataPlaneVerified",
                "capabilities", "counters", "selectedNode", "nodeCount",
            }
            and response.get("ok") is True
            and all(isinstance(response.get(name), str) for name in ("instanceId", "resourceTag", "runtimeEpoch"))
            and isinstance(response.get("generation"), int)
            and not isinstance(response.get("generation"), bool)
            and response["generation"] >= 0
            and isinstance(response.get("manifestDigest"), str)
            and re.fullmatch(r"[0-9a-f]{64}", response["manifestDigest"]) is not None
            and response.get("phase")
            in {"quarantined", "applying", "ready", "active", "error", "disabled", "off", "stopped"}
            and isinstance(response.get("structuralApplied"), bool)
            and isinstance(response.get("dataPlaneVerified"), bool)
            and isinstance(capabilities, dict)
            and set(capabilities)
            == {"v4DnsProxy", "v4TcpProxy", "v4UdpProxy", "v6DnsProxy", "v6TcpProxy", "v6UdpProxy"}
            and all(isinstance(value, bool) for value in capabilities.values())
            and isinstance(counters, dict)
            and set(counters) == counter_keys
            and all(isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in counters.values())
            and isinstance(response.get("selectedNode"), str)
            and all(
                not 0xD800 <= ord(character) <= 0xDFFF
                for character in response["selectedNode"]
            )
            and len(response["selectedNode"].encode("utf-8")) <= 128
            and isinstance(response.get("nodeCount"), int)
            and not isinstance(response.get("nodeCount"), bool)
            and 0 <= response["nodeCount"] <= 512
        )

    def _proxy_root_simple(
        self,
        arguments: list[str],
        *,
        payload: Optional[bytes | bytearray] = None,
        stdin_file: Any = None,
        timeout: int = 120,
    ) -> bool:
        returncode, output = self._proxy_root_process(
            arguments,
            payload=payload,
            stdin_file=stdin_file,
            timeout=timeout,
        )
        return returncode == 0 and output in {b"", b"\n"}

    def _proxy_remote_exists(self, path: str) -> bool:
        returncode, output = self._proxy_root_process(["test", "-e", path], timeout=15)
        if output not in {b"", b"\n"}:
            raise InstanceError("engine_response_invalid", "proxy host probe response is invalid")
        if returncode == 0:
            return True
        if returncode == 1:
            return False
        raise InstanceError("engine_unavailable", "proxy host probe failed")

    def _proxy_remote_directory_valid(self, path: str, mode: int) -> bool:
        link_returncode, link_output = self._proxy_root_process(
            ["test", "-L", path],
            timeout=15,
        )
        if link_output not in {b"", b"\n"} or link_returncode not in {0, 1}:
            raise InstanceError("engine_unavailable", "proxy host directory probe failed")
        if link_returncode == 0:
            return False
        directory_returncode, directory_output = self._proxy_root_process(
            ["test", "-d", path],
            timeout=15,
        )
        if directory_output not in {b"", b"\n"} or directory_returncode != 0:
            return False
        returncode, output = self._proxy_root_process(
            ["stat", "-c", "%u:%g:%a", path],
            timeout=15,
            output_limit=128,
        )
        if returncode != 0:
            return False
        try:
            metadata = output.decode("ascii", "strict").strip()
        except UnicodeDecodeError:
            return False
        return metadata == f"0:0:{mode:o}"

    def _proxy_remote_regular_valid(self, path: str, mode: int) -> bool:
        link_returncode, link_output = self._proxy_root_process(
            ["test", "-L", path],
            timeout=15,
        )
        if link_output not in {b"", b"\n"} or link_returncode not in {0, 1}:
            raise InstanceError("engine_unavailable", "proxy host file probe failed")
        if link_returncode == 0:
            return False
        file_returncode, file_output = self._proxy_root_process(
            ["test", "-f", path],
            timeout=15,
        )
        if file_output not in {b"", b"\n"} or file_returncode != 0:
            return False
        returncode, output = self._proxy_root_process(
            ["stat", "-c", "%u:%g:%a:%h", path],
            timeout=15,
            output_limit=128,
        )
        if returncode != 0:
            return False
        try:
            metadata = output.decode("ascii", "strict").strip()
        except UnicodeDecodeError:
            return False
        return metadata == f"0:0:{mode:o}:1"

    def _proxy_install_directory(self, path: str, mode: int) -> None:
        if self._proxy_remote_exists(path):
            if not self._proxy_remote_directory_valid(path, mode):
                raise InstanceError("ownership_mismatch", "proxy directory ownership is invalid")
            return
        created = self._proxy_root_simple(
            ["install", "-d", "-o", "root", "-g", "root", "-m", f"{mode:04o}", path],
            timeout=30,
        )
        if (
            not created
            and not self._proxy_remote_exists(path)
            or not self._proxy_remote_directory_valid(path, mode)
        ):
            raise InstanceError("install_artifact_invalid", "proxy directory staging failed")

    def _proxy_stage_stream(
        self,
        target: str,
        stream: Any,
        mode: int,
        *,
        timeout: int = 120,
    ) -> None:
        if not self._proxy_root_simple(
            ["install", "-o", "root", "-g", "root", "-m", f"{mode:04o}", "/dev/stdin", target],
            stdin_file=stream,
            timeout=timeout,
        ):
            raise InstanceError("install_artifact_invalid", "proxy artifact staging failed")

    def _proxy_stage_bytes(
        self,
        target: str,
        payload: bytes | bytearray,
        mode: int,
    ) -> None:
        if not isinstance(payload, (bytes, bytearray)) or len(payload) > 65536:
            raise InstanceError("internal_contract_error", "proxy payload exceeded its bound")
        if not self._proxy_root_simple(
            ["install", "-o", "root", "-g", "root", "-m", f"{mode:04o}", "/dev/stdin", target],
            payload=payload,
            timeout=30,
        ):
            raise InstanceError("install_artifact_invalid", "proxy payload staging failed")

    def _proxy_remote_sha256(self, path: str) -> str:
        returncode, output = self._proxy_root_process(["sha256sum", "--", path], timeout=30)
        if returncode != 0:
            raise InstanceError("install_artifact_invalid", "proxy artifact verification failed")
        try:
            text = output.decode("ascii", "strict").rstrip("\n")
        except UnicodeDecodeError as exc:
            raise InstanceError("install_artifact_invalid", "proxy artifact verification failed") from exc
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", text)
        if match is None or match.group(2) != path:
            raise InstanceError("install_artifact_invalid", "proxy artifact verification failed")
        return match.group(1)

    @staticmethod
    def _proxy_open_local_file(
        path: Path,
        *,
        limit: int,
        exact_mode: Optional[int] = None,
    ) -> tuple[Any, str]:
        absolute = Path(_pkg().os.path.abspath(_pkg().os.fspath(path)))
        try:
            before = absolute.lstat()
        except OSError as exc:
            raise InstanceError("install_artifact_invalid", "local proxy artifact is unavailable") from exc
        mode = stat.S_IMODE(before.st_mode)
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before.st_uid != _pkg().os.getuid()
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > limit
            or (exact_mode is not None and mode != exact_mode)
            or (exact_mode is None and mode & 0o022)
        ):
            raise InstanceError("install_artifact_invalid", "local proxy artifact ownership or mode is invalid")
        flags = _pkg().os.O_RDONLY | getattr(_pkg().os, "O_CLOEXEC", 0) | getattr(_pkg().os, "O_NOFOLLOW", 0)
        stream: Any = None
        try:
            descriptor = _pkg().os.open(absolute, flags)
            stream = _pkg().os.fdopen(descriptor, "rb", closefd=True)
            current = _pkg().os.fstat(stream.fileno())
            if (
                (current.st_dev, current.st_ino, current.st_size)
                != (before.st_dev, before.st_ino, before.st_size)
                or not stat.S_ISREG(current.st_mode)
                or current.st_uid != _pkg().os.getuid()
                or current.st_nlink != 1
            ):
                raise OSError("local proxy artifact changed")
            digest = hashlib.sha256()
            remaining = limit + 1
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
            if stream.read(1) or stream.tell() != current.st_size:
                raise OSError("local proxy artifact exceeded its bound")
            stream.seek(0)
            return stream, digest.hexdigest()
        except OSError as exc:
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
            raise InstanceError("install_artifact_invalid", "local proxy artifact validation failed") from exc

    def _proxy_stage_control_bundle(self, expected_digest: str) -> dict[str, str]:
        root = self.context.project_root
        artifact_root = self._artifact_consumer_root("liveDeploy")
        staging = f"/var/lib/xenoid/proxy/control-{expected_digest}"
        ready = f"{staging}/READY"
        self._proxy_install_directory("/var/lib/xenoid", 0o755)
        self._proxy_install_directory("/var/lib/xenoid/proxy", 0o711)
        if self._proxy_remote_exists(staging):
            if not self._proxy_remote_directory_valid(staging, 0o700):
                raise InstanceError("ownership_mismatch", "proxy control staging ownership is invalid")
            creator = False
        else:
            creator = self._proxy_root_simple(
                ["mkdir", "-m", "0700", staging],
                timeout=30,
            )
            if not creator and not self._proxy_remote_directory_valid(staging, 0o700):
                raise InstanceError("install_artifact_invalid", "proxy control staging failed")
        if not self._proxy_remote_directory_valid(staging, 0o700):
            raise InstanceError("install_artifact_invalid", "proxy control staging ownership is invalid")
        populate = creator
        if not creator:
            deadline = _pkg().time.monotonic() + 30
            while _pkg().time.monotonic() < deadline and not self._proxy_remote_exists(ready):
                _pkg().time.sleep(0.1)
            populate = not self._proxy_remote_exists(ready)
        if populate:
            self._proxy_install_directory(f"{staging}/xenoid", 0o755)
        elif not self._proxy_remote_directory_valid(f"{staging}/xenoid", 0o755):
            raise InstanceError("install_artifact_invalid", "proxy control staging is invalid")
        artifacts = (
            (root / "runtime" / "engine" / "xenoid-proxy-engine.py", f"{staging}/xenoid-proxy-engine.py", 0o555),
            (root / "runtime" / "engine" / "xenoid-proxy-agent.py", f"{staging}/xenoid-proxy-agent.py", 0o555),
            (root / "runtime" / "engine" / "xenoid-proxy-compile-worker.py", f"{staging}/xenoid-proxy-compile-worker.py", 0o555),
            (root / "runtime" / "engine" / "xenoid-proxy-fetch-worker.py", f"{staging}/xenoid-proxy-fetch-worker.py", 0o555),
            (root / "runtime" / "engine" / "xenoid-proxy-agent@.service", f"{staging}/xenoid-proxy-agent@.service", 0o444),
            (
                artifact_root
                / "native"
                / "xenoid-proxy-sandbox"
                / "xenoid-proxy-sandbox",
                f"{staging}/xenoid-proxy-sandbox",
                0o555,
            ),
            (root / "src" / "xenoid" / "__init__.py", f"{staging}/xenoid/__init__.py", 0o444),
            (root / "src" / "xenoid" / "proxy_source.py", f"{staging}/xenoid/proxy_source.py", 0o444),
            (root / "src" / "xenoid" / "proxy_protocol.py", f"{staging}/xenoid/proxy_protocol.py", 0o444),
        )
        digests: dict[str, str] = {}
        total = 0
        for local, remote, target_mode in artifacts:
            stream, digest = self._proxy_open_local_file(local, limit=8 * 1024 * 1024)
            try:
                total += _pkg().os.fstat(stream.fileno()).st_size
                if total > 32 * 1024 * 1024:
                    raise InstanceError("install_artifact_invalid", "proxy control bundle exceeded its bound")
                if populate:
                    self._proxy_stage_stream(remote, stream, target_mode)
            finally:
                stream.close()
            if (
                not self._proxy_remote_regular_valid(remote, target_mode)
                or self._proxy_remote_sha256(remote) != digest
            ):
                raise InstanceError("install_artifact_invalid", "proxy control bundle verification failed")
            digests[remote] = digest
        if self._proxy_expected_control_digest(digests, staging) != expected_digest:
            raise InstanceError("install_artifact_invalid", "proxy control bundle changed during staging")
        ready_payload = (expected_digest + "\n").encode("ascii")
        if populate:
            self._proxy_stage_bytes(ready, ready_payload, 0o444)
        returncode, ready_output = self._proxy_root_process(
            ["cat", "--", ready],
            timeout=15,
            output_limit=128,
        )
        if (
            returncode != 0
            or ready_output != ready_payload
            or not self._proxy_remote_regular_valid(ready, 0o444)
        ):
            raise InstanceError("install_artifact_invalid", "proxy control staging is incomplete")
        return digests

    def _proxy_expected_control_digest(
        self,
        staged: dict[str, str],
        base: str = "/var/lib/xenoid/proxy/control-v1",
    ) -> str:
        files = {
            "/usr/libexec/xenoid-proxy-engine.py": staged[f"{base}/xenoid-proxy-engine.py"],
            "/etc/systemd/system/xenoid-proxy-agent@.service": staged[f"{base}/xenoid-proxy-agent@.service"],
            "/usr/libexec/xenoid-proxy-sandbox": staged[f"{base}/xenoid-proxy-sandbox"],
            "/usr/libexec/xenoid-proxy-agent.py": staged[f"{base}/xenoid-proxy-agent.py"],
            "/usr/libexec/xenoid-proxy-compile-worker.py": staged[f"{base}/xenoid-proxy-compile-worker.py"],
            "/usr/libexec/xenoid-proxy-fetch-worker.py": staged[f"{base}/xenoid-proxy-fetch-worker.py"],
            "/usr/lib/xenoid-proxy/python/xenoid/__init__.py": staged[f"{base}/xenoid/__init__.py"],
            "/usr/lib/xenoid-proxy/python/xenoid/proxy_source.py": staged[f"{base}/xenoid/proxy_source.py"],
            "/usr/lib/xenoid-proxy/python/xenoid/proxy_protocol.py": staged[f"{base}/xenoid/proxy_protocol.py"],
        }
        return hashlib.sha256(
            json.dumps(files, sort_keys=True, separators=(",", ":")).encode("ascii")
        ).hexdigest()

    def _proxy_live_identity(self, *, require_running: bool = True) -> tuple[str, str]:
        container, error = self._owned_container_record()
        if container is None:
            if require_running:
                raise InstanceError("resource_conflict", error)
            ensured = self.ensure_network()
            if ensured.get("ok") is not True:
                raise InstanceError(
                    "runtime_identity_mismatch",
                    "instance Docker network is unavailable",
                )
            network, _ = self._inspect_docker_object(
                "network",
                self.lease.network_name,
            )
            network_id = (
                network.get("Id") if isinstance(network, Mapping) else None
            )
            if (
                not isinstance(network, Mapping)
                or not self._network_matches_lease(dict(network))
                or not isinstance(network_id, str)
                or re.fullmatch(r"[0-9a-f]{64}", network_id) is None
            ):
                raise InstanceError(
                    "runtime_identity_mismatch",
                    "instance Docker network identity is invalid",
                )
            return "0" * 64, network_id
        state = container.get("State")
        if (
            not isinstance(state, dict)
            or (require_running and state.get("Running") is not True)
        ):
            raise InstanceError("runtime_identity_mismatch", "instance container state is invalid")
        network, _ = self._inspect_docker_object("network", self.lease.network_name)
        if network is None or not network or not self._network_matches_lease(network):
            raise InstanceError("runtime_identity_mismatch", "instance Docker network identity is invalid")
        container_id = container.get("Id")
        network_id = network.get("Id")
        networks = container.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.lease.network_name) if isinstance(networks, dict) else None
        if (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or not isinstance(network_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", network_id) is None
            or not isinstance(endpoint, dict)
            or (
                require_running
                and endpoint.get("NetworkID") != network_id
            )
            or (
                not require_running
                and endpoint.get("NetworkID") not in ("", network_id)
            )
        ):
            raise InstanceError("runtime_identity_mismatch", "instance runtime identity is invalid")
        return container_id, network_id

    def _proxy_manifest_document(
        self,
        runtime_epoch: str,
        generation: int,
        container_id: str,
        network_id: str,
    ) -> dict[str, Any]:
        if (
            not isinstance(runtime_epoch, str)
            or re.fullmatch(r"[A-Za-z0-9._-]{16,128}", runtime_epoch) is None
            or not isinstance(generation, int)
            or isinstance(generation, bool)
            or not 0 <= generation < (1 << 63)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or re.fullmatch(r"[0-9a-f]{64}", network_id) is None
        ):
            raise InstanceError("manifest_invalid", "proxy runtime identity is invalid")
        instance_id = self.context.instance_id
        tag = self.context.resource_tag
        state = f"/var/lib/xenoid/proxy/instances/{instance_id}"
        manifest: dict[str, Any] = {
            "schema": "dev.xenoid.proxy-engine/v1",
            "manifestDigest": "",
            "instanceId": instance_id,
            "resourceTag": tag,
            "runtimeEpoch": runtime_epoch,
            "generation": generation,
            "containerId": container_id,
            "networkId": network_id,
            "bridgeName": self.lease.bridge_name,
            "proxyNamespace": f"xenoid-p-{tag}",
            "android": {
                "ipv4": self.lease.ipv4_address,
                "ipv6": self.lease.ipv6_address,
                "mac": self.lease.mac_address.lower(),
            },
            "users": {
                "proxy": f"xpm{tag}",
                "fetcher": f"xpf{tag}",
                "compiler": f"xpc{tag}",
                "agent": f"xpa{tag}",
            },
            "veth": {
                "host": self.lease.host_veth,
                "proxy": self.lease.proxy_veth,
                "hostIpv4": self.lease.transfer_ipv4_host,
                "proxyIpv4": self.lease.transfer_ipv4_proxy,
                "hostIpv6": self.lease.transfer_ipv6_host,
                "proxyIpv6": self.lease.transfer_ipv6_proxy,
            },
            "routing": {
                "mark": self.lease.mark_base,
                "mask": self.lease.mark_mask,
                "tables": list(self.lease.route_tables),
                "rulePriorities": list(self.lease.rule_priorities),
            },
            "engine": {
                "binaryPath": "/usr/lib/xenoid/proxy/mihomo-v1.19.29",
                "binarySha256": "8e02308f672e89c076bfc2fa1b03379bd54e58b0bafa81ffb01113fcf6da348d",
            },
            "paths": {
                "config": f"{state}/config.yaml",
                "state": state,
                "key": f"{state}/agent.key",
            },
            "daemon": {
                "ip": self.lease.ipv4_address,
                "port": self.lease.android_daemon_port,
                "adbPort": self.lease.android_adb_port,
            },
        }
        digest_source = dict(manifest)
        digest_source.pop("manifestDigest")
        manifest["manifestDigest"] = hashlib.sha256(
            json.dumps(
                digest_source,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
        ).hexdigest()
        return manifest

    def _proxy_validate_manifest(
        self,
        document: Any,
        *,
        require_live: bool,
        allow_stopped: bool = False,
    ) -> dict[str, Any]:
        if (
            not isinstance(document, dict)
            or set(document)
            != {
                "schema", "manifestDigest", "instanceId", "resourceTag", "runtimeEpoch",
                "generation", "containerId", "networkId", "bridgeName", "proxyNamespace",
                "android", "users", "veth", "routing", "engine", "paths", "daemon",
            }
        ):
            raise InstanceError("manifest_invalid", "proxy manifest is invalid")
        container_id = document.get("containerId")
        network_id = document.get("networkId")
        if require_live:
            expected_container, expected_network = self._proxy_live_identity(
                require_running=not allow_stopped
            )
            if (
                (container_id, network_id)
                != (expected_container, expected_network)
                and not (
                    container_id == "0" * 64
                    and network_id == expected_network
                    and isinstance(document.get("runtimeEpoch"), str)
                    and document["runtimeEpoch"].startswith("control-")
                )
            ):
                raise InstanceError(
                    "runtime_identity_mismatch",
                    "proxy manifest runtime identity is stale",
                )
        elif (
            not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or not isinstance(network_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", network_id) is None
        ):
            raise InstanceError("manifest_invalid", "proxy manifest is invalid")
        expected = self._proxy_manifest_document(
            document.get("runtimeEpoch"),
            document.get("generation"),
            container_id,
            network_id,
        )
        if document != expected:
            raise InstanceError("ownership_mismatch", "proxy manifest does not match this instance")
        return document

    def _proxy_read_manifest(
        self,
        *,
        require_live: bool,
        allow_absent: bool,
        allow_stopped: bool = False,
    ) -> Optional[dict[str, Any]]:
        if not self._proxy_remote_exists(self._proxy_manifest_path):
            if allow_absent:
                return None
            raise InstanceError("engine_not_prepared", "proxy engine is not prepared")
        returncode, output = self._proxy_root_process(
            ["cat", "--", self._proxy_manifest_path],
            timeout=30,
            output_limit=65536,
        )
        if returncode != 0 or len(output) < 3 or len(output) > 65536:
            raise InstanceError("manifest_invalid", "proxy manifest could not be read")
        try:
            document = self._proxy_json_document(output.decode("ascii", "strict"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise InstanceError("manifest_invalid", "proxy manifest is invalid") from exc
        validated = self._proxy_validate_manifest(
            document,
            require_live=require_live,
            allow_stopped=allow_stopped,
        )
        canonical = (
            json.dumps(
                validated,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
            + b"\n"
        )
        if output != canonical:
            raise InstanceError("manifest_invalid", "proxy manifest encoding is invalid")
        return validated

    def _proxy_restore_manifest_from_ownership(
        self,
        *,
        allow_stopped: bool,
    ) -> dict[str, Any]:
        """Restore volatile proxy manifest state after an engine-host reboot."""
        owner_path = f"{self._proxy_state_path}/engine-ownership.json"
        if not self._proxy_remote_regular_valid(owner_path, 0o600):
            raise InstanceError("ownership_mismatch", "proxy ownership state is invalid")
        # The ledger is engine protocol state: accept exactly what the engine
        # accepts (read_json 1 MiB size bound, validate_owner 2048-resource
        # bound) so a valid ledger always restores the volatile /run manifest
        # after an engine-host reboot without hand edits.
        returncode, output = self._proxy_root_process(
            ["cat", "--", owner_path],
            timeout=30,
            output_limit=1048576,
        )
        if returncode != 0 or not 3 <= len(output) <= 1048576:
            raise InstanceError("ownership_mismatch", "proxy ownership state could not be read")
        try:
            owner = self._proxy_json_document(output.decode("ascii", "strict"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise InstanceError("ownership_mismatch", "proxy ownership state is invalid") from exc
        if (
            not isinstance(owner, dict)
            or set(owner)
            != {
                "schema", "instanceId", "resourceTag", "runtimeEpoch",
                "manifestDigest", "leaseDigest", "manifestGeneration",
                "appliedGeneration", "phase", "activeCandidate", "candidate",
                "previous", "binarySha256", "pythonPath", "resources",
            }
            or owner.get("schema") != "dev.xenoid.proxy-engine.ownership/v1"
            or owner.get("instanceId") != self.context.instance_id
            or owner.get("resourceTag") != self.context.resource_tag
            or not isinstance(owner.get("runtimeEpoch"), str)
            or not isinstance(owner.get("manifestGeneration"), int)
            or isinstance(owner.get("manifestGeneration"), bool)
            or not isinstance(owner.get("manifestDigest"), str)
            or re.fullmatch(r"[0-9a-f]{64}", owner["manifestDigest"]) is None
            or not isinstance(owner.get("resources"), list)
            or len(owner["resources"]) > 2048
        ):
            raise InstanceError("ownership_mismatch", "proxy ownership state is invalid")
        canonical = (
            json.dumps(
                owner,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
            + b"\n"
        )
        if output != canonical:
            raise InstanceError("ownership_mismatch", "proxy ownership encoding is invalid")
        container_id, network_id = self._proxy_live_identity(
            require_running=not allow_stopped
        )
        manifest = self._proxy_manifest_document(
            owner["runtimeEpoch"],
            owner["manifestGeneration"],
            container_id,
            network_id,
        )
        if manifest["manifestDigest"] != owner["manifestDigest"]:
            raise InstanceError("ownership_mismatch", "proxy ownership runtime identity is stale")
        self._proxy_stage_manifest(manifest, allow_stopped=allow_stopped)
        return manifest

    def _proxy_stage_manifest(
        self,
        manifest: dict[str, Any],
        *,
        allow_stopped: bool = False,
    ) -> None:
        self._proxy_install_directory("/run/xenoid", 0o755)
        self._proxy_install_directory("/run/xenoid/proxy", 0o755)
        self._proxy_install_directory(self._proxy_runtime_path, 0o711)
        payload = (
            json.dumps(manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
            + b"\n"
        )
        staged_path = f"{self._proxy_runtime_path}/.manifest.json.new"
        self._proxy_stage_bytes(staged_path, payload, 0o600)
        if (
            not self._proxy_remote_regular_valid(staged_path, 0o600)
            or self._proxy_remote_sha256(staged_path)
            != hashlib.sha256(payload).hexdigest()
            or not self._proxy_root_simple(
                ["mv", "-f", "--", staged_path, self._proxy_manifest_path],
                timeout=30,
            )
        ):
            raise InstanceError("manifest_invalid", "proxy manifest staging failed")
        if (
            self._proxy_read_manifest(
                require_live=True,
                allow_absent=False,
                allow_stopped=allow_stopped,
            )
            != manifest
        ):
            raise InstanceError("manifest_invalid", "staged proxy manifest verification failed")

    def _proxy_feature_absent(self) -> bool:
        fixed_paths = (
            self._proxy_state_path,
            self._proxy_runtime_path,
            f"/run/netns/xenoid-p-{self.context.resource_tag}",
            f"/sys/class/net/{self.lease.host_veth}",
        )
        any_path_exists = any(
            self._proxy_remote_exists(path) for path in fixed_paths
        )
        unit_active = self._proxy_root_simple(
            ["systemctl", "is-active", "--quiet", self._proxy_systemd_unit()],
            timeout=15,
        )
        if not any_path_exists and not unit_active:
            return True
        if not self._proxy_remote_exists(self._proxy_manifest_path):
            raise InstanceError("cleanup_incomplete", "partial proxy engine state remains")
        return False

    def _proxy_agent_active(self, manifest: dict[str, Any]) -> bool:
        if not self._proxy_root_simple(
            ["systemctl", "is-active", "--quiet", self._proxy_systemd_unit()],
            timeout=15,
        ):
            return False
        pid_returncode, pid_output = self._proxy_root_process(
            ["systemctl", "show", "--property=MainPID", "--value", self._proxy_systemd_unit()],
            timeout=15,
            output_limit=64,
        )
        try:
            pid_text = pid_output.decode("ascii", "strict").strip()
        except UnicodeDecodeError:
            return False
        if pid_returncode != 0 or re.fullmatch(r"[1-9][0-9]{0,9}", pid_text) is None:
            return False
        command_returncode, command_output = self._proxy_root_process(
            ["cat", "--", f"/proc/{pid_text}/cmdline"],
            timeout=15,
            output_limit=4096,
        )
        command = command_output.rstrip(b"\0").split(b"\0")
        if (
            command_returncode != 0
            or len(command) < 4
            or command[-3:]
            != [
                b"/usr/libexec/xenoid-proxy-agent.py",
                b"--manifest",
                self._proxy_manifest_path.encode("ascii"),
            ]
        ):
            return False
        user_returncode, user_output = self._proxy_root_process(
            ["stat", "-c", "%U", f"/proc/{pid_text}"],
            timeout=15,
            output_limit=64,
        )
        if (
            user_returncode != 0
            or user_output.decode("ascii", "ignore").strip()
            != f"xpa{self.context.resource_tag}"
        ):
            return False
        returncode, output = self._proxy_root_process(
            ["cat", "--", f"{self._proxy_state_path}/agent-status.json"],
            timeout=15,
            output_limit=4096,
        )
        if returncode != 0 or not 3 <= len(output) <= 4096:
            return False
        try:
            status = self._proxy_json_document(output.decode("ascii", "strict"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            return False
        return (
            isinstance(status, dict)
            and set(status)
            == {"schema", "instanceId", "resourceTag", "runtimeEpoch", "generation", "phase", "errorCode", "updatedAt"}
            and status.get("schema") == "dev.xenoid.proxy-agent.status/v1"
            and status.get("instanceId") == self.context.instance_id
            and status.get("resourceTag") == self.context.resource_tag
            and status.get("runtimeEpoch") == manifest["runtimeEpoch"]
            and isinstance(status.get("generation"), int)
            and not isinstance(status.get("generation"), bool)
            and status["generation"] >= manifest["generation"]
            and status.get("phase") in {"starting", "quarantined", "applying", "ready", "error", "disabled"}
            and isinstance(status.get("errorCode"), str)
            and isinstance(status.get("updatedAt"), int)
            and not isinstance(status.get("updatedAt"), bool)
            and abs(_pkg().time.time() - status["updatedAt"]) <= 90
        )

    def _proxy_local_control_digest(self) -> str:
        root = self.context.project_root
        artifact_root = self._artifact_consumer_root("liveDeploy")
        base = "/var/lib/xenoid/proxy/control-v1"
        local_files = (
            (root / "runtime" / "engine" / "xenoid-proxy-engine.py", f"{base}/xenoid-proxy-engine.py"),
            (root / "runtime" / "engine" / "xenoid-proxy-agent.py", f"{base}/xenoid-proxy-agent.py"),
            (root / "runtime" / "engine" / "xenoid-proxy-compile-worker.py", f"{base}/xenoid-proxy-compile-worker.py"),
            (root / "runtime" / "engine" / "xenoid-proxy-fetch-worker.py", f"{base}/xenoid-proxy-fetch-worker.py"),
            (root / "runtime" / "engine" / "xenoid-proxy-agent@.service", f"{base}/xenoid-proxy-agent@.service"),
            (artifact_root / "native" / "xenoid-proxy-sandbox" / "xenoid-proxy-sandbox", f"{base}/xenoid-proxy-sandbox"),
            (root / "src" / "xenoid" / "__init__.py", f"{base}/xenoid/__init__.py"),
            (root / "src" / "xenoid" / "proxy_source.py", f"{base}/xenoid/proxy_source.py"),
            (root / "src" / "xenoid" / "proxy_protocol.py", f"{base}/xenoid/proxy_protocol.py"),
        )
        digests: dict[str, str] = {}
        total = 0
        for local, staged in local_files:
            stream, digest = self._proxy_open_local_file(local, limit=8 * 1024 * 1024)
            try:
                total += _pkg().os.fstat(stream.fileno()).st_size
            finally:
                stream.close()
            if total > 32 * 1024 * 1024:
                raise InstanceError("install_artifact_invalid", "proxy control bundle exceeded its bound")
            digests[staged] = digest
        return self._proxy_expected_control_digest(digests)

    def proxy_prerequisite(self, *, allow_stopped: bool = False) -> dict[str, Any]:
        self.ensure_instance_lease()
        container_id, network_id = self._proxy_live_identity(
            require_running=not allow_stopped
        )
        existing = self._proxy_read_manifest(
            require_live=False,
            allow_absent=True,
            allow_stopped=allow_stopped,
        )
        if (
            isinstance(existing, Mapping)
            and (existing.get("containerId"), existing.get("networkId"))
            != (container_id, network_id)
            and not (
                existing.get("containerId") == "0" * 64
                and container_id != "0" * 64
                and existing.get("networkId") == network_id
            )
        ):
            raise InstanceError(
                "runtime_identity_mismatch",
                "proxy manifest runtime identity is stale",
            )
        if existing is None:
            state_exists = self._proxy_remote_exists(self._proxy_state_path)
            runtime_exists = self._proxy_remote_exists(self._proxy_runtime_path)
            if state_exists:
                existing = self._proxy_restore_manifest_from_ownership(
                    allow_stopped=allow_stopped
                )
            elif runtime_exists:
                raise InstanceError("ownership_mismatch", "partial proxy instance state exists")
            else:
                existing = self._proxy_manifest_document(
                    f"control-{self.context.resource_tag}-{self.lease.transaction_id}",
                    0,
                    container_id,
                    network_id,
                )
                self._proxy_stage_manifest(existing, allow_stopped=allow_stopped)
        if (
            isinstance(existing, Mapping)
            and existing.get("containerId") == "0" * 64
            and container_id != "0" * 64
        ):
            existing = self._proxy_manifest_document(
                f"control-{self.context.resource_tag}-{secrets.token_hex(16)}",
                int(existing["generation"]),
                container_id,
                network_id,
            )
            self._proxy_stage_manifest(existing, allow_stopped=allow_stopped)
        expected_digest = self._proxy_local_control_digest()
        checked = self._proxy_root_json("check-control")
        if checked.get("ok") is True and checked.get("controlDigest") == expected_digest:
            return self._proxy_root_json("prepare-host", timeout=90)
        owns_engine_state = (
            self._proxy_remote_exists(f"{self._proxy_state_path}/engine-ownership.json")
            or self._proxy_remote_exists(f"{self._proxy_state_path}/mustBlock")
        )
        agent_service_active = self._proxy_root_simple(
            ["systemctl", "is-active", "--quiet", self._proxy_systemd_unit()],
            timeout=15,
        )
        staged: Optional[dict[str, str]] = None
        staging = f"/var/lib/xenoid/proxy/control-{expected_digest}"
        if owns_engine_state or agent_service_active:
            quarantined = self._proxy_root_json("quarantine")
            if (
                quarantined.get("ok") is not True
                and quarantined.get("code")
                in {
                    "runtime_identity_mismatch",
                    "ownership_mismatch",
                    "cleanup_incomplete",
                }
            ):
                # Repair an older installed control helper that rejected Docker's
                # valid stopped-container representation. Staging is inert; the
                # candidate still validates the existing signed manifest/owner.
                staged = self._proxy_stage_control_bundle(expected_digest)
                quarantined = self._proxy_root_json(
                    "quarantine",
                    helper=f"{staging}/xenoid-proxy-engine.py",
                    timeout=180,
                )
            if quarantined.get("ok") is not True:
                return quarantined
            if not self._proxy_stop_agent():
                return self._proxy_failure("agent_stop_failed")
        if staged is None:
            staged = self._proxy_stage_control_bundle(expected_digest)
        installed = self._proxy_root_json(
            "install-control",
            helper=f"{staging}/xenoid-proxy-engine.py",
            timeout=900,
        )
        if installed.get("ok") is not True:
            return installed
        if self._proxy_remote_sha256(self._proxy_installed_helper) != staged[f"{staging}/xenoid-proxy-engine.py"]:
            return self._proxy_failure("install_artifact_invalid")
        rechecked = self._proxy_root_json("check-control")
        if rechecked.get("ok") is not True or rechecked.get("controlDigest") != expected_digest:
            return self._proxy_failure("install_artifact_invalid")
        return {"ok": True}

    def proxy_bootstrap_quarantine(self) -> dict[str, Any]:
        """Install the host fail-closed guard before a stopped Android container starts."""
        deadline = _pkg().time.monotonic() + 30.0
        while True:
            try:
                prerequisite = self.proxy_prerequisite(allow_stopped=True)
            except InstanceError as exc:
                if exc.code == "runtime_identity_mismatch" and _pkg().time.monotonic() < deadline:
                    _pkg().time.sleep(0.1)
                    continue
                raise
            if prerequisite.get("ok") is True:
                break
            if prerequisite.get("code") != "runtime_identity_mismatch" or _pkg().time.monotonic() >= deadline:
                return prerequisite
            _pkg().time.sleep(0.1)
        while True:
            guarded = self._proxy_root_json("quarantine")
            if guarded.get("ok") is True:
                return {"ok": True, "quarantined": True}
            if guarded.get("code") != "runtime_identity_mismatch" or _pkg().time.monotonic() >= deadline:
                return guarded
            _pkg().time.sleep(0.1)

    def proxy_prepare_asset(self, asset_path: Optional[Path]) -> dict[str, Any]:
        self.ensure_instance_lease()
        prerequisite = self.proxy_prerequisite()
        if prerequisite.get("ok") is not True:
            return prerequisite
        if asset_path is not None:
            stream, digest = self._proxy_open_local_file(
                Path(asset_path),
                limit=64 * 1024 * 1024,
                exact_mode=0o600,
            )
            try:
                if digest != "9a868b5e40ad91d9d71e1b41b0cfce78aaba44360c30df74a723f8e3926a86c":
                    return self._proxy_failure("binary_digest_mismatch")
                self._proxy_install_directory("/run/xenoid", 0o755)
                self._proxy_install_directory("/run/xenoid/proxy", 0o755)
                self._proxy_install_directory(self._proxy_runtime_path, 0o711)
                self._proxy_stage_stream(
                    f"{self._proxy_runtime_path}/mihomo-v1.19.29.gz",
                    stream,
                    0o600,
                    timeout=180,
                )
            finally:
                stream.close()
        result = self._proxy_root_json("install-asset", timeout=900)
        if result.get("ok") is not True:
            return result
        if self._proxy_remote_exists(f"{self._proxy_runtime_path}/mihomo-v1.19.29.gz"):
            return self._proxy_failure("cleanup_incomplete")
        return {"ok": True}

    @staticmethod
    def _proxy_validate_secret(value: str) -> bool:
        if not isinstance(value, str) or len(value) != 44 or value[-1:] != "=":
            return False
        decoded: Optional[bytearray] = None
        try:
            decoded = bytearray(base64.b64decode(value, validate=True))
            return (
                len(decoded) == 32
                and base64.b64encode(decoded).decode("ascii") == value
            )
        except (ValueError, TypeError):
            return False
        finally:
            if decoded is not None:
                for index in range(len(decoded)):
                    decoded[index] = 0

    def _proxy_systemd_unit(self) -> str:
        return f"xenoid-proxy-agent@{self.context.resource_tag}.service"

    def _proxy_stop_agent(self) -> bool:
        returncode, output = self._proxy_root_process(
            ["systemctl", "stop", self._proxy_systemd_unit()],
            timeout=45,
        )
        return returncode in {0, 5} and output in {b"", b"\n"}

    def _proxy_discard_agent_key(self) -> bool:
        try:
            discarded = self._proxy_root_json("discard-key")
            return (
                discarded.get("ok") is True
                and not self._proxy_remote_exists(
                    f"{self._proxy_state_path}/agent.key"
                )
            )
        except InstanceError:
            return False

    def proxy_start_agent(
        self,
        runtime_epoch: str,
        generation: int,
        master_key: str,
        agent_token: str,
        enabled: bool,
    ) -> dict[str, Any]:
        self.ensure_instance_lease()
        if (
            not isinstance(enabled, bool)
            or not self._proxy_validate_secret(master_key)
            or not self._proxy_validate_secret(agent_token)
        ):
            return self._proxy_failure("agent_bootstrap_failed")
        container_id, network_id = self._proxy_live_identity()
        manifest = self._proxy_manifest_document(
            runtime_epoch,
            generation,
            container_id,
            network_id,
        )
        prerequisite = self.proxy_prerequisite()
        if prerequisite.get("ok") is not True:
            return prerequisite
        if enabled:
            prepared_asset = self.proxy_prepare_asset(None)
            if prepared_asset.get("ok") is not True:
                return prepared_asset
        previous = self._proxy_read_manifest(require_live=True, allow_absent=False)
        if previous is not None and generation < previous["generation"]:
            return self._proxy_failure("generation_stale")
        quarantined = self._proxy_root_json("quarantine")
        if quarantined.get("ok") is not True:
            return quarantined
        if not self._proxy_stop_agent():
            return self._proxy_failure("agent_stop_failed")
        self._proxy_stage_manifest(manifest)
        transitioned = self._proxy_root_json("prepare" if enabled else "off", timeout=180)
        if transitioned.get("ok") is not True:
            return transitioned
        key_path = f"{self._proxy_state_path}/agent.key"
        key_payload = bytearray(b'{"agentToken":"')
        key_payload.extend(ord(character) for character in agent_token)
        key_payload.extend(b'","masterKey":"')
        key_payload.extend(ord(character) for character in master_key)
        key_payload.extend(b'"}\n')
        try:
            self._proxy_stage_bytes(key_path, key_payload, 0o400)
            if not self._proxy_remote_regular_valid(key_path, 0o400):
                raise InstanceError("agent_bootstrap_failed", "proxy key staging failed")
        except InstanceError as exc:
            key_removed = self._proxy_discard_agent_key()
            self._proxy_root_json("quarantine")
            if not key_removed:
                raise InstanceError(
                    "agent_key_cleanup_failed",
                    "proxy key cleanup failed",
                ) from exc
            raise
        finally:
            for index in range(len(key_payload)):
                key_payload[index] = 0
        self._proxy_root_process(
            ["systemctl", "reset-failed", self._proxy_systemd_unit()],
            timeout=30,
            output_limit=1024,
        )
        if not self._proxy_root_simple(
            ["systemctl", "start", self._proxy_systemd_unit()],
            timeout=60,
        ):
            key_removed = self._proxy_discard_agent_key()
            self._proxy_root_json("quarantine")
            return self._proxy_failure(
                "agent_start_failed" if key_removed else "agent_key_cleanup_failed"
            )
        deadline = _pkg().time.monotonic() + 15
        while _pkg().time.monotonic() < deadline:
            if (
                not self._proxy_remote_exists(key_path)
                and self._proxy_agent_active(manifest)
            ):
                break
            _pkg().time.sleep(0.25)
        else:
            self._proxy_stop_agent()
            key_removed = self._proxy_discard_agent_key()
            self._proxy_root_json("quarantine")
            return self._proxy_failure(
                "agent_start_failed" if key_removed else "agent_key_cleanup_failed"
            )
        return {
            "ok": True,
            "instanceId": self.context.instance_id,
            "resourceTag": self.context.resource_tag,
            "runtimeEpoch": runtime_epoch,
            "generation": generation,
            "phase": "starting",
            "structuralApplied": False,
            "dataPlaneVerified": False,
        }

    def proxy_engine_status(self) -> dict[str, Any]:
        self.ensure_instance_lease()
        try:
            manifest = self._proxy_read_manifest(
                require_live=True,
                allow_absent=False,
            )
            if manifest is None:
                return self._proxy_failure("engine_not_prepared")
            agent_active = self._proxy_agent_active(manifest)
            result = self._proxy_root_json("status")
        except InstanceError as exc:
            return self._proxy_failure(exc.code)
        if result.get("ok") is not True:
            return result
        if (
            not agent_active
            and not (
                result.get("phase") == "off"
                and result.get("structuralApplied") is True
                and result.get("dataPlaneVerified") is True
            )
        ):
            return self._proxy_failure("agent_stale")
        if (
            result.get("instanceId") != self.context.instance_id
            or result.get("resourceTag") != self.context.resource_tag
            or result.get("runtimeEpoch") != manifest["runtimeEpoch"]
            or result.get("manifestDigest") != manifest["manifestDigest"]
            or result.get("generation") < manifest["generation"]
        ):
            return self._proxy_failure("runtime_identity_mismatch")
        return result

    def proxy_quarantine(self, generation: Optional[int] = None) -> dict[str, Any]:
        self.ensure_instance_lease()
        if (
            generation is not None
            and (
                not isinstance(generation, int)
                or isinstance(generation, bool)
                or not 0 <= generation < (1 << 63)
            )
        ):
            return self._proxy_failure("generation_stale")
        try:
            if self._proxy_feature_absent():
                return {"ok": True, "notPrepared": True}
            manifest = self._proxy_read_manifest(require_live=False, allow_absent=False)
            if manifest is None:
                return self._proxy_failure("engine_not_prepared")
        except InstanceError as exc:
            return self._proxy_failure(exc.code)
        return self._proxy_root_json("quarantine")

    def proxy_off(
        self,
        generation: int,
        *,
        runtime_epoch: Optional[str] = None,
    ) -> dict[str, Any]:
        self.ensure_instance_lease()
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or not 0 <= generation < (1 << 63)
            or runtime_epoch is not None
            and (
                not isinstance(runtime_epoch, str)
                or re.fullmatch(r"[A-Za-z0-9._-]{16,128}", runtime_epoch) is None
            )
        ):
            return self._proxy_failure("generation_stale")

        def fail_closed(code: str) -> dict[str, Any]:
            try:
                self._proxy_root_json("quarantine")
            except Exception:
                pass
            return self._proxy_failure(code)
        try:
            if self._proxy_feature_absent():
                if runtime_epoch is None:
                    return self._proxy_failure("engine_not_prepared")
                return {
                    "ok": True,
                    "phase": "off",
                    "generation": generation,
                    "runtimeEpoch": runtime_epoch,
                    "structuralApplied": True,
                    "dataPlaneVerified": True,
                    "agentAbsent": True,
                    "routingAbsent": True,
                }
            manifest = self._proxy_read_manifest(require_live=True, allow_absent=False)
            if manifest is None:
                return self._proxy_failure("engine_not_prepared")
            guarded = self._proxy_root_json("quarantine")
            if guarded.get("ok") is not True:
                return guarded
            if generation < manifest["generation"]:
                return self._proxy_failure("generation_stale")
            if not self._proxy_stop_agent():
                return fail_closed("agent_stop_failed")
            discarded = self._proxy_root_json("discard-key")
            if (
                discarded.get("ok") is not True
                or self._proxy_remote_exists(f"{self._proxy_state_path}/agent.key")
            ):
                return fail_closed("agent_key_cleanup_failed")
            target_epoch = runtime_epoch or manifest["runtimeEpoch"]
            if (
                generation != manifest["generation"]
                or target_epoch != manifest["runtimeEpoch"]
            ):
                manifest = self._proxy_manifest_document(
                    target_epoch,
                    generation,
                    manifest["containerId"],
                    manifest["networkId"],
                )
                self._proxy_stage_manifest(manifest)
            result = self._proxy_root_json("off", timeout=180)
            if result.get("ok") is not True:
                code = result.get("code")
                return fail_closed(code if isinstance(code, str) else "off_unverified")
            if self._proxy_root_simple(
                ["systemctl", "is-active", "--quiet", self._proxy_systemd_unit()],
                timeout=15,
            ):
                return fail_closed("agent_stop_failed")
            verified = self._proxy_root_json("status")
            if (
                verified.get("ok") is not True
                or verified.get("instanceId") != self.context.instance_id
                or verified.get("resourceTag") != self.context.resource_tag
                or verified.get("runtimeEpoch") != target_epoch
                or verified.get("generation") != generation
                or verified.get("phase") != "off"
                or verified.get("structuralApplied") is not True
                or verified.get("dataPlaneVerified") is not True
            ):
                return fail_closed("off_unverified")
        except InstanceError as exc:
            return fail_closed(exc.code)
        return {
            "ok": True,
            "phase": "off",
            "generation": generation,
            "runtimeEpoch": target_epoch,
            "structuralApplied": True,
            "dataPlaneVerified": True,
            "agentAbsent": True,
            "routingAbsent": True,
        }

    def proxy_cleanup(self) -> dict[str, Any]:
        self.ensure_instance_lease()
        try:
            if self._proxy_feature_absent():
                return {"ok": True, "notPrepared": True}
            self._proxy_read_manifest(require_live=False, allow_absent=False)
            if not self._proxy_stop_agent():
                return self._proxy_failure("agent_stop_failed")
            result = self._proxy_root_json("cleanup", timeout=180)
            if (
                result.get("ok") is not True
                and result.get("code") == "cleanup_incomplete"
            ):
                expected_digest = self._proxy_local_control_digest()
                self._proxy_stage_control_bundle(expected_digest)
                result = self._proxy_root_json(
                    "cleanup",
                    helper=(
                        f"/var/lib/xenoid/proxy/control-{expected_digest}"
                        "/xenoid-proxy-engine.py"
                    ),
                    timeout=180,
                )
        except InstanceError as exc:
            return self._proxy_failure(exc.code)
        if result.get("ok") is not True:
            return result
        try:
            if not self._proxy_feature_absent():
                return self._proxy_failure("cleanup_incomplete")
        except InstanceError as exc:
            return self._proxy_failure(exc.code)
        return result
