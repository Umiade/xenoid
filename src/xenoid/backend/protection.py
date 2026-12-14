# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from contextlib import contextmanager
import re
import selectors
import shlex
import signal
import subprocess
from typing import Any, Iterator, Mapping, Optional

from ..config import InstanceError
from ..protection import SharedProtectionManager

from ._constants import _SHA256_PATTERN, _pkg, _runtime_archetype


class ProtectionMixin:
    def build_ebpf_command(self) -> list[str]:
        script = self.context.project_root / "scripts" / "build-ebpf.sh"
        cmd = [str(script)]
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            target = ssh_cmd[-1]
            cmd.extend(["--ssh", target])
            if "-p" in ssh_cmd:
                port = ssh_cmd[ssh_cmd.index("-p") + 1]
                cmd.extend(["--ssh-port", port])
            return cmd
        if self.should_use_colima():
            self._append_colima_mode(cmd)
            return cmd
        cmd.append("--local")
        return cmd

    def ebpf_action_command(self, action: str) -> list[str]:
        script = self.context.project_root / "runtime" / "engine" / "load-ebpf.sh"
        cmd = [str(script)]
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            target = ssh_cmd[-1]
            cmd.extend(["--ssh", target])
            if "-p" in ssh_cmd:
                port = ssh_cmd[ssh_cmd.index("-p") + 1]
                cmd.extend(["--ssh-port", port])
        elif self.should_use_colima():
            self._append_colima_mode(cmd)
        else:
            cmd.append("--local")
        cmd.append(action)
        return cmd

    def build_kmod_command(self) -> list[str]:
        script = self.context.project_root / "scripts" / "build-kmod.sh"
        cmd = [str(script)]
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            # Pass user@host and optional -p port as ENGINE_SSH / ENGINE_SSH_PORT via flags.
            target = ssh_cmd[-1]
            cmd.extend(["--ssh", target])
            if "-p" in ssh_cmd:
                port = ssh_cmd[ssh_cmd.index("-p") + 1]
                cmd.extend(["--ssh-port", port])
            return cmd
        if self.should_use_colima():
            self._append_colima_mode(cmd)
            return cmd
        cmd.append("--local")
        return cmd

    def shared_protection_manager(self) -> SharedProtectionManager:
        if self._shared_protection is None:
            self._shared_protection = _pkg().SharedProtectionManager(self)
        return self._shared_protection

    @contextmanager
    def _shared_protection_engine_lock(self) -> Iterator[None]:
        script = r'''
set -eu
p=/run/lock/xenoid-shared-protection.lock
if [ ! -e "$p" ]; then (set -C; umask 077; : >"$p") 2>/dev/null || true; fi
[ ! -L "$p" ] && [ -f "$p" ]
[ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
exec flock -x "$p" sh -c '
set -eu
d=/run/xenoid/shared-protection-capabilities
install -d -o root -g root -m 0700 "$d"
[ ! -L "$d" ] && [ "$(stat -c "%u:%g:%a" "$d")" = "0:0:700" ]
nonce=$(od -An -N32 -tx1 /dev/urandom | tr -d " \n")
case "$nonce" in *[!0-9a-f]*|"") exit 1;; esac
cap="$d/$nonce"
umask 077
(set -C; : >"$cap")
[ ! -L "$cap" ] && [ "$(stat -c "%u:%g:%a:%h" "$cap")" = "0:0:600:1" ]
trap "rm -f -- \"$cap\"" EXIT HUP INT TERM
( printf "XENOID_LOCKED %s\n" "$nonce" )
cat >/dev/null
'
'''
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            command = [
                *ssh_cmd,
                shlex.join(
                    [
                        "sudo",
                        "-n",
                        "sh",
                        "-c",
                        script,
                        "xenoid-shared-protection-lock",
                    ]
                ),
            ]
        elif self.should_use_colima():
            command = self._colima_ssh_command(
                "sudo", "-n", "sh", "-c", script,
                "xenoid-shared-protection-lock",
            )
        elif self.docker_endpoint_host().startswith("tcp://"):
            raise InstanceError(
                "shared_protection_engine_unavailable",
                "engine host transport cannot execute protection operations",
            )
        else:
            command = [
                "sudo",
                "-n",
                "sh",
                "-c",
                script,
                "xenoid-shared-protection-lock",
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
        selector = selectors.DefaultSelector()
        capability: Optional[str] = None
        acquired = False
        try:
            if process.stdout is None or process.stderr is None:
                raise InstanceError(
                    "shared_protection_lock_failed",
                    "engine-host protection lock process is unavailable",
                )
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            wait_seconds = _pkg().bounded_timeout(120.0) or 120.0
            deadline = _pkg().time.monotonic() + max(0.001, wait_seconds)
            while _pkg().time.monotonic() < deadline and process.poll() is None:
                cancellation = self.cancellation_event
                if (
                    cancellation is not None
                    and callable(getattr(cancellation, "is_set", None))
                    and cancellation.is_set()
                ):
                    raise InstanceError(
                        "shared_protection_cancelled",
                        "engine-host protection operation was cancelled",
                    )
                events = selector.select(
                    min(1.0, max(0.001, deadline - _pkg().time.monotonic()))
                )
                for key, _ in events:
                    line = key.fileobj.readline()
                    match = re.fullmatch(
                        r"XENOID_LOCKED ([0-9a-f]{64})\n",
                        line,
                    )
                    if key.fileobj is process.stdout and match is not None:
                        capability = match.group(1)
                        acquired = True
                        break
                if acquired:
                    break
            if not acquired and process.poll() is not None:
                remainder = process.stdout.read(4097)
                if len(remainder) <= 4096:
                    for line in remainder.splitlines(keepends=True):
                        match = re.fullmatch(
                            r"XENOID_LOCKED ([0-9a-f]{64})\n",
                            line,
                        )
                        if match is not None:
                            capability = match.group(1)
                            acquired = True
                            break
            if not acquired:
                raise InstanceError(
                    "shared_protection_lock_timeout"
                    if process.poll() is None
                    else "shared_protection_lock_failed",
                    "engine-host protection lock is unavailable",
                )
            self._shared_protection_capability = capability
            yield
            if process.poll() is not None:
                raise InstanceError(
                    "shared_protection_lock_lost",
                    "engine-host protection lock was lost",
                )
        finally:
            self._shared_protection_capability = None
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

    def _shared_protection_engine_shell(
        self,
        script: str,
        *,
        timeout: int = 120,
    ) -> Any:
        capability = self._shared_protection_capability
        if (
            not isinstance(capability, str)
            or _SHA256_PATTERN.fullmatch(capability) is None
        ):
            raise InstanceError(
                "shared_protection_lock_lost",
                "engine-host protection capability is unavailable",
            )
        cap_path = (
            "/run/xenoid/shared-protection-capabilities/" + capability
        )
        watchdog = (
            'cap=$1; command=$2; parent=$PPID; target=$$; '
            '(trap "" TERM; while kill -0 "$parent" 2>/dev/null '
            '&& test -f "$cap"; do sleep 0.1; done; '
            'kill -TERM -- -"$target" 2>/dev/null || true; sleep 5; '
            'kill -KILL -- -"$target" 2>/dev/null || true) & watcher=$!; '
            'set +e; sh -c "$command"; rc=$?; set -e; '
            'set -e; kill -KILL "$watcher" 2>/dev/null || true; '
            'wait "$watcher" 2>/dev/null || true; exit "$rc"'
        )
        remote = [
            "sudo",
            "-n",
            "setsid",
            "--wait",
            "sh",
            "-c",
            watchdog,
            "xenoid-protection",
            cap_path,
            script,
        ]
        ssh_cmd = self.remote_docker_ssh_cmd()
        if ssh_cmd:
            command = [*ssh_cmd, shlex.join(remote)]
        elif self.should_use_colima():
            command = self._colima_ssh_command(*remote)
        elif self.docker_endpoint_host().startswith("tcp://"):
            raise InstanceError(
                "shared_protection_engine_unavailable",
                "engine host transport cannot execute protection operations",
            )
        else:
            command = remote
        seconds = _pkg().bounded_timeout(float(timeout)) or float(timeout)
        bounded = _pkg().run_bounded(
            command,
            cwd=self.context.project_root,
            deadline=_pkg().time.monotonic() + max(0.001, seconds),
            env=self.docker_env(),
            cancelled=self.cancellation_event,
            project_root=self.context.project_root,
        )
        returncode = bounded.returncode
        if returncode is None:
            returncode = (
                124
                if bounded.state == "timed_out"
                else 130
                if bounded.state == "cancelled"
                else 1
            )
        stderr = bounded.stderr_tail
        if bounded.error_code:
            stderr = (stderr + "\n" + bounded.error_code).strip()
        return _pkg().subprocess.CompletedProcess(
            command,
            returncode,
            bounded.stdout_tail,
            stderr,
        )

    def shared_protection_status(self) -> dict[str, Any]:
        manager = self.shared_protection_manager()
        if (
            getattr(self, "_shared_protection_capability", None) is None
            and type(self)._shared_protection_engine_lock is _pkg().RuntimeManager._shared_protection_engine_lock
            and "_shared_protection_engine_lock" not in self.__dict__
            and type(manager).status is _pkg().SharedProtectionManager.status
            and type(manager).statfs_fsid_status is _pkg().SharedProtectionManager.statfs_fsid_status
        ):
            try:
                with self._shared_protection_engine_lock():
                    status = dict(manager.status())
                    statfs_fsid = manager.statfs_fsid_status()
            except BaseException:
                status = dict(manager.status())
                statfs_fsid = manager.statfs_fsid_status()
        else:
            status = dict(manager.status())
            statfs_fsid = manager.statfs_fsid_status()
        status["statfsFsid"] = statfs_fsid
        if (
            status.get("ok") is True
            and statfs_fsid.get("running") is True
            and (
                statfs_fsid.get("ok") is not True
                or statfs_fsid.get("published") is not True
            )
        ):
            status["ok"] = False
            status["error"] = str(
                statfs_fsid.get("error") or "statfs_fsid_diverged"
            )
        return status

    def build_shared_protection(self) -> dict[str, Any]:
        return self.shared_protection_manager().prepare()

    def unload_shared_ebpf(self, *, maintenance: bool) -> dict[str, Any]:
        return self.shared_protection_manager().unload_ebpf(
            maintenance=maintenance,
        )

    def smoke_shared_protection(self) -> dict[str, Any]:
        return self.shared_protection_manager().smoke()

    def kernel_module_status(self) -> dict[str, Any]:
        status = self.shared_protection_status()
        kernel = status.get("kernel")
        return dict(kernel) if isinstance(kernel, Mapping) else {
            "ok": False,
            "loaded": False,
            "error": status.get("error", "shared_protection_status_failed"),
        }

    def ebpf_status(self) -> dict[str, Any]:
        status = self.shared_protection_status()
        ebpf = status.get("ebpf")
        return dict(ebpf) if isinstance(ebpf, Mapping) else {
            "ok": False,
            "loaded": False,
            "error": status.get("error", "shared_protection_status_failed"),
        }

    def image_protection_status(self) -> dict[str, Any]:
        command = (
            "test -x /system/bin/xenoid-prop-area && "
            "test -x /system/bin/xenoid-overlay-helper && "
            "test -x /system/bin/xenoid-sensorshal && "
            "test -x /system/bin/hw/android.hardware.camera.provider-service-aidl && "
            "test ! -e /system/bin/xenoid-camerahal && "
            "test ! -e /system/bin/hw/xenoid-camerahal && "
            "test ! -e /system/etc/init/xenoid-camerahal.rc && "
            "test ! -e /system/etc/init/hw/xenoid-camerahal.rc && "
            "test -r /system/etc/init/android.hardware.camera.provider-service-aidl.rc && "
            "grep -q '^service vendor.camera-provider-aidl ' "
            "/system/etc/init/android.hardware.camera.provider-service-aidl.rc && "
            "test -r /system/lib64/libpiex_shim.so && "
            "test ! -e /system/lib64/libxenoid_core.so && "
            "grep -a -q 'libpiex_shim.so' /system/bin/app_process64 && "
            "! grep -q 'setenv LD_PRELOAD' /system/etc/init/hw/init.zygote64.rc && "
            "test -x /system/bin/xenoid-app-process && "
            "! grep -a -q 'libpiex_shim.so' /system/bin/xenoid-app-process && "
            "test -r /system/lib64/libxenoid_svcman.so && "
            "grep -a -q 'libxenoid_svcman.so' /system/bin/servicemanager && "
            "test -x /system/bin/hw/android.hardware.security.keymint-service && "
            "test -r /system/etc/init/android.hardware.security.keymint-service.rc && "
            "grep -q '^service vendor.keymint-aidl ' "
            "/system/etc/init/android.hardware.security.keymint-service.rc && "
            "test -r /vendor/etc/vintf/manifest/android.hardware.security.keymint.IKeyMintDevice.xml && "
            "grep -q 'IKeyMintDevice/default' "
            "/vendor/etc/vintf/manifest/android.hardware.security.keymint.IKeyMintDevice.xml && "
            "test -r /system/etc/init/keystore2.rc && "
            "grep -q '^service keystore2 /system/bin/keystore2 /data/misc/keystore$' "
            "/system/etc/init/keystore2.rc && "
            "test \"$(grep -c '^service keystore2 ' /system/etc/init/keystore2.rc)\" = 1 && "
            "! grep -q 'LD_PRELOAD' /system/etc/init/keystore2.rc && "
            "test \"$(getprop init.svc.vendor.keymint-aidl)\" = running && "
            "service list | grep -q 'android.hardware.security.keymint.IKeyMintDevice/default' && "
            "test \"$(getprop init.svc.keystore2)\" = running && "
            "keystore_pid=$(pidof keystore2 | cut -d' ' -f1) && "
            "test -n \"$keystore_pid\" && "
            "test \"$(readlink /proc/$keystore_pid/exe)\" = /system/bin/keystore2 && "
            "test -x /vendor/bin/hw/android.hardware.keymaster@4.1-service && "
            "test \"$(getprop init.svc.vendor.keymaster-4-1)\" = running && "
            "test \"$(getprop init.svc.vendor.sensors-hal-aidl)\" = running && "
            "test \"$(getprop init.svc.vendor.camera-provider-aidl)\" = running && "
            f"test \"$(getprop ro.hardware)\" = {_runtime_archetype(self).hardware} && "
            f"test \"$(getprop ro.product.device)\" = {_runtime_archetype(self).device} && "
            "zygote_pid=$(pidof zygote64 | cut -d' ' -f1) && "
            "test -n \"$zygote_pid\" && "
            "grep -q ' /proc/cpuinfo ' /proc/$zygote_pid/mountinfo && "
            "grep -q ' /proc/version ' /proc/$zygote_pid/mountinfo && "
            "test -r /proc/meminfo && "
            "grep -q '^MemTotal:[[:space:]]\\+[0-9]\\+ kB$' /proc/meminfo && "
            "grep -q '^MemFree:[[:space:]]\\+[0-9]\\+ kB$' /proc/meminfo && "
            "grep -q '^MemAvailable:[[:space:]]\\+[0-9]\\+ kB$' /proc/meminfo && "
            "test -r /proc/interrupts && "
            "head -n 1 /proc/interrupts | grep -q 'CPU0' && "
            "test -r /proc/softirqs && "
            "head -n 1 /proc/softirqs | grep -q 'CPU0' && "
            "test \"$(cat /sys/fs/selinux/enforce)\" = 1 && "
            "! grep -Eiq 'docker|containerd' /proc/self/cgroup"
        )
        result = self.docker_exec(["sh", "-c", command], timeout=30)
        shared = self.shared_protection_status()
        kernel = shared.get("kernel") if isinstance(shared, Mapping) else None
        ebpf = shared.get("ebpf") if isinstance(shared, Mapping) else None
        expected_digest = (
            shared.get("expectedDigest") if isinstance(shared, Mapping) else None
        )
        current_digest = (
            shared.get("currentDigest") if isinstance(shared, Mapping) else None
        )
        shared_ok = bool(
            isinstance(shared, Mapping)
            and shared.get("ok") is True
            and isinstance(expected_digest, str)
            and _SHA256_PATTERN.fullmatch(expected_digest) is not None
            and current_digest == expected_digest
            and isinstance(kernel, Mapping)
            and kernel.get("ok") is True
            and kernel.get("loaded") is True
            and isinstance(ebpf, Mapping)
            and ebpf.get("ok") is True
            and ebpf.get("loaded") is True
            and ebpf.get("attach") == "lsm"
            and ebpf.get("schema") == "dev.xenoid.ebpf-deployment/v2"
        )
        result["sharedProtection"] = {
            "ok": shared_ok,
            "expectedDigest": expected_digest,
            "currentDigest": current_digest,
            "kernelLoaded": bool(
                isinstance(kernel, Mapping) and kernel.get("loaded") is True
            ),
            "ebpfLoaded": bool(
                isinstance(ebpf, Mapping) and ebpf.get("loaded") is True
            ),
            "ebpfAttach": ebpf.get("attach") if isinstance(ebpf, Mapping) else None,
        }
        if not shared_ok:
            result["ok"] = False
            if not result.get("error"):
                result["error"] = str(
                    (shared.get("error") if isinstance(shared, Mapping) else None)
                    or "shared_protection_not_ready"
                )
        result["components"] = [
            "property-area",
            "overlay",
            "zygote-compatibility",
            "sensor-hal",
            "camera-provider",
            "keymint-interceptor",
            "stock-keymaster-4.1",
            "shared-protection",
        ]
        return result

    def observe_shared_protection(self) -> dict[str, Any]:
        return self.shared_protection_status()

    def maintain_shared_protection(
        self,
        expected_digest: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.shared_protection_manager().ensure(expected_digest)

    def reconcile_protection(
        self,
        action: Any,
        expected_digest: Optional[str] = None,
    ) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        if name in {"maintain", "maintenance", "drift", "reconcile"}:
            result = dict(self.maintain_shared_protection(expected_digest))
            if result.get("ok") is not True:
                return result
            failed = self._republish_statfs_fsid_after_start(result)
            return failed if failed is not None else result
        observed = self.observe_shared_protection()
        if expected_digest is not None and (
            _SHA256_PATTERN.fullmatch(expected_digest) is None
            or observed.get("currentDigest") != expected_digest
        ):
            return {
                **observed,
                "ok": False,
                "error": "shared_protection_digest_mismatch",
                "expectedDigest": expected_digest,
            }
        return observed
