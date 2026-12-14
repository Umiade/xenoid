# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import hashlib
import re
import secrets
import shlex
import stat
import subprocess
from typing import Any, BinaryIO, Optional

from ..config import InstanceError
from ..daemon_client import KEYBOX_MAX_SOURCE_BYTES

from ._constants import (
    _ADB_TUNNEL_FATAL_ERRORS,
    _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
    _CAMERA_UPLOAD_MIN_BYTES_PER_SECOND,
    _CAMERA_UPLOAD_SETUP_SECONDS,
    _CAMERA_UPLOAD_TIMEOUT_CAP_SECONDS,
    _CAMERA_UPLOAD_TIMEOUT_FLOOR_SECONDS,
    _KEYBOX_CLEANUP_SCRIPT,
    _KEYBOX_STAGE_SCRIPT,
    _KEYBOX_STAGING_PATH,
    _pkg,
)


def _camera_upload_timeout_seconds(size: int) -> int:
    transfer_seconds = (
        size + _CAMERA_UPLOAD_MIN_BYTES_PER_SECOND - 1
    ) // _CAMERA_UPLOAD_MIN_BYTES_PER_SECOND
    return min(
        _CAMERA_UPLOAD_TIMEOUT_CAP_SECONDS,
        max(
            _CAMERA_UPLOAD_TIMEOUT_FLOOR_SECONDS,
            _CAMERA_UPLOAD_SETUP_SECONDS + transfer_seconds,
        ),
    )


class AdbStagingMixin:
    def ensure_adb_authorized_key(self) -> dict[str, Any]:
        """Authorize the current host ADB identity before the first TCP connection."""
        # Starting the local server also generates ~/.android/adbkey{,.pub} when
        # this is the host's first ADB use.
        self.adb(["start-server"])
        candidates: list[tuple[str, Path]] = []
        vendor_keys = _pkg().os.environ.get("ADB_VENDOR_KEYS", "")
        for raw in vendor_keys.split(_pkg().os.pathsep):
            if not raw:
                continue
            candidate = Path(raw).expanduser()
            if candidate.is_dir():
                candidate = candidate / "adbkey.pub"
            elif candidate.suffix != ".pub":
                candidate = Path(f"{candidate}.pub")
            candidates.append(("ADB_VENDOR_KEYS", candidate))
        candidates.append(("default", Path.home() / ".android" / "adbkey.pub"))

        label = ""
        public_key = ""
        for candidate_label, candidate in candidates:
            try:
                value = candidate.read_text().strip()
            except OSError:
                continue
            if value:
                label = candidate_label
                public_key = value
                break
        if not public_key:
            return {"ok": False, "error": "host ADB public key not found"}

        probe = self.docker_exec(
            [
                "sh",
                "-c",
                "target=/data/misc/adb/adb_keys; "
                "if [ -f \"$target\" ] && [ ! -L \"$target\" ]; then "
                "printf 'META=%s\\n' \"$(stat -c '%u:%g:%a' \"$target\" 2>/dev/null || true)\"; "
                "cat \"$target\" 2>/dev/null || true; fi",
            ]
        ).get("stdout", "")
        probe_lines = str(probe).splitlines()
        meta_ok = False
        key_lines = probe_lines
        if probe_lines and probe_lines[0].startswith("META="):
            meta_ok = probe_lines[0] == "META=1000:2000:640"
            key_lines = probe_lines[1:]
        keys = [line.strip() for line in key_lines if line.strip()]
        if public_key in keys and meta_ok:
            return {
                "ok": True,
                "source": label,
                "keyCount": len(keys),
                "alreadyPresent": True,
            }
        if public_key not in keys:
            keys.append(public_key)
        payload = "\n".join(keys) + "\n"
        container, ownership_error = self._owned_container_record()
        if container is None:
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": ownership_error,
            }
        payload_bytes = payload.encode("utf-8")
        if len(payload_bytes) > 64 * 1024:
            return {"ok": False, "error": "adb_keys_too_large", "source": label}
        upload_token = secrets.token_hex(16)
        remote_stage = f"/data/local/tmp/.xenoid-adb-keys-{upload_token}"
        marker = f"/data/local/tmp/.xenoid-adb-watch-{upload_token}"
        temporary_target = (
            f"/data/misc/adb/.adb_keys.xenoid-{upload_token}"
        )
        expected_sha = hashlib.sha256(payload_bytes).hexdigest()
        command = (
            "set -eu; "
            f"stage={shlex.quote(remote_stage)}; "
            f"marker={shlex.quote(marker)}; "
            f"tmp={shlex.quote(temporary_target)}; "
            "target=/data/misc/adb/adb_keys; "
            "trap 'rm -f \"$tmp\" \"$stage\" \"$marker\"' "
            "EXIT HUP INT TERM; "
            "umask 077; mkdir -p /data/local/tmp; "
            "test -d /data/local/tmp && "
            "test ! -L /data/local/tmp; "
            "test ! -e \"$stage\" && test ! -L \"$stage\"; "
            "test ! -e \"$marker\" && test ! -L \"$marker\"; "
            "printf '%s' \"$$\" > \"$marker\"; "
            "cat > \"$stage\"; "
            "test -f \"$stage\" && test ! -L \"$stage\"; "
            f"test \"$(wc -c < \"$stage\")\" = {len(payload_bytes)}; "
            f"test \"$(sha256sum \"$stage\" | cut -d' ' -f1)\" "
            f"= {expected_sha}; "
            "mkdir -p /data/misc/adb; "
            "test -d /data/misc/adb && "
            "test ! -L /data/misc/adb; "
            "cp \"$stage\" \"$tmp\"; chown 1000:2000 \"$tmp\"; "
            "chmod 640 \"$tmp\"; "
            "(restorecon \"$tmp\" >/dev/null 2>&1 || true); "
            "mv -f \"$tmp\" \"$target\""
        )
        bounded = _pkg().run_bounded(
            [
                *self.docker_base_cmd(),
                "exec",
                "-i",
                container["Id"],
                "sh",
                "-c",
                command,
            ],
            cwd=self.context.project_root,
            deadline=_pkg().time.monotonic() + 20.0,
            env=self.docker_env(),
            input_bytes=payload_bytes,
            max_input_bytes=64 * 1024,
            cancelled=self.cancellation_event,
            project_root=self.context.project_root,
        )
        cleanup_ok = True
        if not bounded.ok:
            cleanup_script = (
                f"marker={shlex.quote(marker)}; "
                f"stage={shlex.quote(remote_stage)}; "
                f"tmp={shlex.quote(temporary_target)}; pid=''; "
                "value=$(cat \"$marker\" 2>/dev/null || true); "
                "case \"$value\" in ''|*[!0-9]*) ;; *) pid=$value;; "
                "esac; "
                "case \"$pid\" in '') ;; *) "
                "kill -TERM \"$pid\" 2>/dev/null || true; "
                "sleep 1; kill -KILL \"$pid\" 2>/dev/null || true;; "
                "esac; rm -f \"$marker\" \"$stage\" \"$tmp\"; "
                "test ! -e \"$marker\" && test ! -L \"$marker\" && "
                "test ! -e \"$stage\" && test ! -L \"$stage\" && "
                "test ! -e \"$tmp\" && test ! -L \"$tmp\""
            )
            cleanup = _pkg().run_bounded(
                [
                    *self.docker_base_cmd(),
                    "exec",
                    container["Id"],
                    "sh",
                    "-c",
                    cleanup_script,
                ],
                cwd=self.context.project_root,
                deadline=_pkg().time.monotonic() + 10.0,
                env=self.docker_env(),
                project_root=self.context.project_root,
            )
            cleanup_ok = cleanup.ok
        verified = self.docker_exec(
            [
                "sh",
                "-c",
                "sha256sum /data/misc/adb/adb_keys | "
                "cut -d' ' -f1",
            ]
        )
        target_matches = (
            str(verified.get("stdout") or "").strip() == expected_sha
        )
        recovered = not bounded.ok and cleanup_ok and target_matches
        return {
            "ok": target_matches and (bounded.ok or recovered),
            "returncode": bounded.returncode,
            "state": "passed" if recovered else bounded.state,
            "error": (
                None
                if bounded.ok or recovered
                else "adb_keys_remote_cleanup_failed"
                if not cleanup_ok
                else bounded.error_code
            ),
            "stderr": bounded.stderr_tail,
            "source": label,
            "keyCount": len(keys),
            "recoveredAfterCancellation": recovered,
        }

    def switch_adbd_port_via_docker(self) -> dict[str, Any]:
        """Move adbd to the leased Android ADB port via docker exec."""
        desired = str(self.lease.android_adb_port)
        if desired == "5555":
            return {"ok": True, "skipped": True}
        # Container creation already passes service.adb.tcp.port. A listening
        # daemon on that exact port is ready; restarting it here races the host
        # transport and PackageManager calls immediately after adb_wait().
        current = self.docker_exec(["getprop", "service.adb.tcp.port"])
        listener_current = self.docker_exec(
            ["sh", "-c", "ss -ltn 2>/dev/null | grep ':" + desired + "' || true"],
            timeout=10,
        )
        if desired in str(listener_current.get("stdout", "")):
            return {
                "ok": True,
                "already": True,
                "port": desired,
                "getprop": current,
                "listener": listener_current,
            }
        setp = self.docker_exec(["sh", "-c", "setprop service.adb.tcp.port " + desired])
        restart = self.docker_exec(["sh", "-c", "setprop ctl.restart adbd"])
        deadline = _pkg().time.time() + 30
        listen: dict[str, Any] = {}
        while _pkg().time.time() < deadline:
            listen = self.docker_exec(
                ["sh", "-c", "ss -ltn 2>/dev/null | grep ':" + desired + "' || true"],
                timeout=10,
            )
            if desired in str(listen.get("stdout", "")):
                break
            _pkg().time.sleep(1)
        ok = desired in str(listen.get("stdout", ""))
        return {
            "ok": ok,
            "port": desired,
            "setprop": setp,
            "restart": restart,
            "listener": listen,
        }

    def adb(
        self,
        args: list[str],
        timeout: Optional[float] = None,
        output_limit: Optional[int] = None,
        *,
        interactive: bool = False,
    ) -> dict[str, Any]:
        adb_bin = _pkg().which("adb")
        if adb_bin is None:
            return {"ok": False, "error": "adb not found"}
        if args and args[0] == "kill-server":
            return {
                "ok": False,
                "error": "resource_conflict",
                "message": "global ADB server shutdown is not instance scoped",
            }
        global_command = bool(
            args
            and args[0] in {"--version", "version", "start-server"}
        )
        if not global_command:
            owned, error = self._owned_container()
            if not owned:
                return {"ok": False, "error": "resource_conflict", "message": error}
            if not (args and args[0] in {"disconnect", "devices"}):
                try:
                    self.ensure_adb_tunnel(
                        timeout=min(
                            _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
                            max(1.0, float(timeout)) if timeout is not None else _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
                        )
                    )
                except InstanceError as exc:
                    return {"ok": False, "error": exc.code, "message": str(exc)}
        if args and args[0] == "connect":
            cmd = [adb_bin, "connect", self.adb_target]
        elif global_command or (args and args[0] == "devices"):
            cmd = [adb_bin, *args]
        else:
            cmd = [adb_bin, "-s", self.adb_target, *args]
        if interactive:
            try:
                completed = _pkg().subprocess.run(cmd, check=False)
            except Exception as e:
                return {"ok": False, "error": str(e), "command": cmd}
            return {
                "ok": completed.returncode == 0,
                "returncode": completed.returncode,
                "command": cmd,
            }
        effective_timeout = timeout
        if effective_timeout is None:
            sub = args[0] if args else ""
            effective_timeout = 300 if sub in {"install", "install-multiple", "push", "pull", "backup", "restore"} else 15
        try:
            proc = _pkg().run(cmd, timeout=effective_timeout, output_limit=output_limit)
        except Exception as e:
            return {"ok": False, "error": str(e), "command": cmd}
        stdout = proc.stdout
        if args and args[0] == "devices":
            lines = [
                line
                for line in (proc.stdout or "").splitlines()
                if line.startswith("List of devices")
                or line.partition("\t")[0].strip() == self.adb_target
            ]
            stdout = "\n".join(lines) + ("\n" if lines else "")
        result: dict[str, Any] = {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": stdout, "stderr": proc.stderr, "command": cmd}
        if output_limit is not None:
            result["state"] = getattr(proc, "xenoid_state", "failed")
            result["outputLimit"] = output_limit
            result["stdoutTruncated"] = bool(getattr(proc, "xenoid_stdout_truncated", False))
            result["stderrTruncated"] = bool(getattr(proc, "xenoid_stderr_truncated", False))
            error_code = getattr(proc, "xenoid_error_code", None)
            if error_code:
                result["errorCode"] = error_code
        return result

    def adb_disconnect(self) -> dict[str, Any]:
        """Drop only this instance's transport before reconnecting a new container."""
        adb_bin = _pkg().which("adb")
        if adb_bin is None:
            return {"ok": False, "error": "adb not found"}
        try:
            proc = _pkg().run([adb_bin, "disconnect", self.adb_target], timeout=5)
        except Exception as error:
            return {"ok": False, "error": str(error)}
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "command": [adb_bin, "disconnect", self.adb_target],
        }

    def adb_connect(self) -> dict[str, Any]:
        adb_bin = _pkg().which("adb")
        if adb_bin is None:
            return {"ok": False, "error": "adb not found"}
        try:
            state = _pkg().run([adb_bin, "-s", self.adb_target, "get-state"], timeout=5)
            state_text = ((state.stdout or "") + (state.stderr or "")).lower()
            if "offline" in state_text:
                _pkg().run([adb_bin, "disconnect", self.adb_target], timeout=5)
        except Exception:
            pass
        return self.adb(["connect"])

    def adb_wait(self, timeout_sec: int = 90) -> dict[str, Any]:
        if _pkg().which("adb") is None:
            return {"ok": False, "error": "adb not found"}
        deadline = _pkg().time.time() + timeout_sec
        last: dict[str, Any] = {}
        backoff = 0.25
        while _pkg().time.time() < deadline:
            conn = self.adb_connect()
            if conn.get("error") in _ADB_TUNNEL_FATAL_ERRORS:
                return conn
            state = self.adb(["get-state"])
            if state.get("error") in _ADB_TUNNEL_FATAL_ERRORS:
                return state
            last = state
            if state.get("ok") and "device" in state.get("stdout", ""):
                boot = self.adb(["shell", "getprop", "sys.boot_completed"])
                if "1" in boot.get("stdout", ""):
                    return {"ok": True, "state": state, "bootCompleted": boot}
            _pkg().time.sleep(min(backoff, max(0.05, deadline - _pkg().time.time())))
            backoff = min(1.0, backoff * 2.0)
        return {"ok": False, "error": "timeout waiting for Android boot", "last": last}

    def ensure_android_adb_port(self) -> dict[str, Any]:
        """Ensure adbd listens on the leased Android-internal port."""
        desired = str(self.lease.android_adb_port)
        cur = self.adb(["shell", "getprop", "service.adb.tcp.port"])
        current = str(cur.get("stdout", "")).strip()
        listener_current = self.adb(["shell", "ss -ltnp 2>/dev/null | grep -E '(^|[^0-9])" + desired + "([^0-9]|$)|:" + desired + "' || true"])
        if current == desired and desired in str(listener_current.get("stdout", "")):
            return {"ok": True, "already": True, "port": desired, "getprop": cur, "listener": listener_current}
        setp = self.adb(["shell", "setprop", "service.adb.tcp.port", desired])
        restart = self.adb(["shell", "setprop", "ctl.restart", "adbd"])
        _pkg().time.sleep(3)
        reconnect = self.adb_connect()
        wait = self.adb_wait(timeout_sec=30)
        verify = self.adb(["shell", "getprop", "service.adb.tcp.port"])
        listener = self.adb(["shell", "ss -ltnp 2>/dev/null | grep -E '(^|[^0-9])" + desired + "([^0-9]|$)|:" + desired + "' || true"])
        ok = desired in str(listener.get("stdout", "")) and bool(wait.get("ok")) and str(verify.get("stdout", "")).strip() == desired
        return {"ok": ok, "from": current, "port": desired, "setprop": setp, "restart": restart, "reconnect": reconnect, "wait": wait, "verify": verify, "listener": listener}

    def enable_adb_root(self) -> dict[str, Any]:
        if _pkg().which("adb") is None:
            return {"ok": False, "rooted": False, "error": "adb not found"}
        root = self.adb(["root"])
        root_output = f"{root.get('stdout', '')}\n{root.get('stderr', '')}".lower()
        production_build = "cannot run as root in production builds" in root_output
        if not production_build:
            _pkg().time.sleep(0.5)
        reconnect = self.adb_connect()
        wait = self.adb_wait(timeout_sec=15 if production_build else 45)
        uid = self.adb(["shell", "id", "-u"]) if wait.get("ok") else {"ok": False}
        uid_value = str(uid.get("stdout", "")).strip()
        rooted = bool(root.get("ok")) and bool(wait.get("ok")) and uid_value == "0"
        skipped = production_build and bool(wait.get("ok")) and uid_value != "0"
        return {
            "ok": rooted or skipped,
            "rooted": rooted,
            "skipped": skipped,
            "reason": "production-build" if skipped else None,
            "root": root,
            "reconnect": reconnect,
            "wait": wait,
            "uid": uid,
            "uidValue": uid_value,
        }

    def forward_daemon_port(
        self,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.adb([
            "forward",
            f"tcp:{self.lease.host_daemon_port}",
            f"tcp:{self.lease.android_daemon_port}",
        ], timeout=timeout)

    def _run_keybox_adb_stream(
        self,
        script: str,
        token: str,
        *,
        stream: Optional[BinaryIO] = None,
        expected_size: int = 0,
        timeout: float = 300,
    ) -> bool:
        """Run a fixed ADB receiver without placing private input in argv.

        Uses `adb shell -T` (shell v2 raw mode): binary stdin is preserved and
        the remote exit status propagates, unlike `exec-in` which always
        reports zero. The staging script self-verifies size/ownership/mode
        before disarming its cleanup trap, so a nonzero status here means the
        content never landed intact.
        """
        adb_bin = _pkg().which("adb")
        if adb_bin is None:
            return False
        owned, _ = self._owned_container()
        if not owned:
            return False
        try:
            self.ensure_adb_tunnel(timeout=min(15.0, max(1.0, timeout)))
        except InstanceError:
            return False
        command = [
            adb_bin,
            "-s",
            self.adb_target,
            "shell",
            "-T",
            "sh -c '" + script.replace("'", "'\"'\"'") + "'",
        ]
        try:
            process = _pkg().subprocess.Popen(
                command,
                stdin=_pkg().subprocess.PIPE,
                stdout=_pkg().subprocess.DEVNULL,
                stderr=_pkg().subprocess.DEVNULL,
            )
        except (OSError, ValueError):
            return False

        try:
            if process.stdin is None:
                raise OSError("ADB input pipe unavailable")
            if stream is not None:
                header = f"{token} {expected_size}\n"
            else:
                header = f"{token}\n"
            process.stdin.write(header.encode("ascii"))
            if stream is not None:
                stream.seek(0)
                remaining = expected_size
                while remaining:
                    chunk = stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise OSError("keybox input changed")
                    process.stdin.write(chunk)
                    remaining -= len(chunk)
                if stream.read(1):
                    raise OSError("keybox input changed")
            process.stdin.close()
            return process.wait(timeout=_pkg().bounded_timeout(timeout)) == 0
        except (OSError, ValueError, subprocess.SubprocessError):
            if process.stdin is not None and not process.stdin.closed:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=_pkg().bounded_timeout(5))
            except (OSError, subprocess.SubprocessError):
                pass
            return False

    def stage_keybox_source(
        self,
        stream: BinaryIO,
        size: int,
    ) -> dict[str, Any]:
        """Stream a validated keybox to a private, shell-owned Android file."""
        try:
            file_state = _pkg().os.fstat(stream.fileno())
        except (AttributeError, OSError, ValueError):
            return {"ok": False, "error": "keybox_upload_failed"}
        permissions = stat.S_IMODE(file_state.st_mode)
        if (
            not stat.S_ISREG(file_state.st_mode)
            or file_state.st_uid != _pkg().os.getuid()
            or permissions not in {0o400, 0o600}
            or isinstance(size, bool)
            or not 0 < size <= KEYBOX_MAX_SOURCE_BYTES
            or file_state.st_size != size
        ):
            return {"ok": False, "error": "keybox_upload_failed"}

        token = secrets.token_hex(16)
        staging_path = f"/data/local/tmp/.keybox-upload-{token}"
        staged = self._run_keybox_adb_stream(
            _KEYBOX_STAGE_SCRIPT,
            token,
            stream=stream,
            expected_size=size,
        )
        if not staged:
            self.cleanup_keybox_staging(staging_path)
            return {"ok": False, "error": "keybox_upload_failed"}
        return {"ok": True, "stagingPath": staging_path}

    def cleanup_keybox_staging(self, staging_path: str) -> dict[str, Any]:
        """Best-effort removal restricted to the generated keybox namespace."""
        match = _KEYBOX_STAGING_PATH.fullmatch(staging_path)
        if match is None:
            return {"ok": False, "error": "keybox_staging_invalid"}
        cleaned = self._run_keybox_adb_stream(
            _KEYBOX_CLEANUP_SCRIPT,
            match.group(1),
        )
        return {
            "ok": cleaned,
            **({} if cleaned else {"error": "keybox_cleanup_failed"}),
        }

    def stage_camera_source(self, local_path: str) -> dict[str, Any]:
        """Upload one immutable camera candidate for daemon-side validation."""
        try:
            source = Path(local_path).expanduser().resolve(strict=True)
            before = source.stat()
            if not stat.S_ISREG(before.st_mode) or before.st_size <= 0:
                return {"ok": False, "error": "camera source must be a nonempty regular file"}

            digest = hashlib.sha256()
            size = 0
            with source.open("rb") as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)

            after = source.stat()
            stable = (
                stat.S_ISREG(after.st_mode)
                and size == before.st_size == after.st_size
                and before.st_dev == after.st_dev
                and before.st_ino == after.st_ino
                and before.st_mtime_ns == after.st_mtime_ns
            )
            if not stable:
                return {"ok": False, "error": "camera source changed while reading"}
        except (OSError, RuntimeError):
            return {"ok": False, "error": "camera source must be a nonempty regular file"}

        staging_path = f"/data/local/tmp/.camera-upload-{secrets.token_hex(16)}"
        push = self.adb(
            ["push", str(source), staging_path],
            timeout=_pkg()._camera_upload_timeout_seconds(size),
        )
        if not push.get("ok"):
            self.cleanup_camera_staging(staging_path)
            return {"ok": False, "error": "camera source upload failed"}
        chmod = self.adb(["shell", "chmod", "0600", staging_path], timeout=300)
        if not chmod.get("ok"):
            self.cleanup_camera_staging(staging_path)
            return {"ok": False, "error": "camera source upload failed"}
        owner = self.adb([
            "shell",
            f'if [ "$(id -u)" = 0 ]; then chown 2000:2000 {staging_path}; fi',
        ], timeout=300)
        if not owner.get("ok"):
            self.cleanup_camera_staging(staging_path)
            return {"ok": False, "error": "camera source upload failed"}
        return {
            "ok": True,
            "stagingPath": staging_path,
            "size": size,
            "sha256": digest.hexdigest(),
        }

    def cleanup_camera_staging(self, staging_path: str) -> dict[str, Any]:
        """Best-effort removal restricted to names generated above."""
        if re.fullmatch(r"/data/local/tmp/\.camera-upload-[0-9a-f]{32}", staging_path) is None:
            return {"ok": False, "error": "invalid camera staging reference"}
        result = self.adb(["shell", "rm", "-f", staging_path], timeout=300)
        return {"ok": bool(result.get("ok"))}

    def grant_daemon_camera_permission(self) -> dict[str, Any]:
        result = self.adb([
            "shell", "pm", "grant", "--user", "0",
            "dev.xenoid.daemon", "android.permission.CAMERA",
        ])
        return {
            "ok": bool(result.get("ok")),
            **({} if result.get("ok") else {"error": "camera permission grant failed"}),
        }

    def launch_daemon_activity_once(
        self,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Request the non-exported service through its exported Activity once."""
        launched = self.adb([
            "shell", "am", "start", "--user", "0", "-n",
            "dev.xenoid.daemon/.MainActivity", "--ez", "bootstrap", "true",
        ], timeout=timeout)
        return {
            "ok": bool(launched.get("ok")),
            **({} if launched.get("ok") else {"error": "daemon_activity_launch_failed"}),
        }

    def launch_camera_self_test(self, run_id: str) -> dict[str, Any]:
        if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id) is None:
            return {"ok": False, "error": "invalid camera self-test run id"}
        result = self.adb([
            "shell", "am", "start", "--user", "0", "-n",
            "dev.xenoid.daemon/.MainActivity",
            "--es", "cameraSelfTestRunId", run_id,
        ])
        return {
            "ok": bool(result.get("ok")),
            **({} if result.get("ok") else {"error": "camera self-test launch failed"}),
        }
