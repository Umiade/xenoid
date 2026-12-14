# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
import base64
import hashlib
import json
import lzma
import re
import secrets
import shlex
import stat
import tempfile
from typing import Any, Mapping, Optional

from ..archetypes import DEFAULT_ARCHETYPE, resolve_archetype_path
from ..config import InstanceError
from ..device_identity import IdentityError
from ..google_services import PROVIDER_MICROG

from ._constants import (
    _CONTROL_PLANE_RECORD,
    _CONTROL_PLANE_SCHEMA,
    _CONVERGENCE_REMOTE_ARTIFACTS,
    _DAEMON_RUNTIME_PERMISSIONS,
    _SHA256_PATTERN,
    _pkg,
)


class DeployMixin:
    @staticmethod
    def _local_deploy_identity(
        path: Path,
        *,
        require_arm64_elf: bool,
    ) -> dict[str, Any]:
        try:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or info.st_nlink != 1
            ):
                raise OSError("deploy artifact is not a private regular file")
            digest = hashlib.sha256()
            header = b""
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    if len(header) < 20:
                        header += chunk[: 20 - len(header)]
                    digest.update(chunk)
        except OSError:
            return {"ok": False, "error": "install_artifact_invalid"}
        machine: Optional[str] = None
        if len(header) >= 20 and header[:4] == b"\x7fELF":
            byte_order = "little" if header[5:6] == b"\x01" else "big"
            machine_number = int.from_bytes(header[18:20], byte_order)
            machine = "arm64" if machine_number == 183 else str(machine_number)
        if require_arm64_elf and (
            header[4:5] != b"\x02"
            or machine != "arm64"
        ):
            return {"ok": False, "error": "install_artifact_architecture_invalid"}
        return {
            "ok": True,
            "sha256": digest.hexdigest(),
            "size": info.st_size,
            "mode": stat.S_IMODE(info.st_mode),
            "architecture": machine,
        }

    def _observe_guest_boot_and_remote_files(
        self,
    ) -> Optional[tuple[dict[str, Any], dict[str, dict[str, Any]]]]:
        parts = [
            "printf 'BOOT=%s\\n' \"$(getprop sys.boot_completed 2>/dev/null || true)\";"
        ]
        for name, (_, remote_path, _) in _CONVERGENCE_REMOTE_ARTIFACTS.items():
            q = shlex.quote(remote_path)
            parts.append(
                f"if [ -f {q} ] && [ ! -L {q} ]; then "
                f"m=$(dd if={q} bs=1 skip=18 count=2 2>/dev/null | od -An -tu2 | tr -d ' '); "
                f"printf 'FILE {name} %s %s %s %s\\n' "
                f"\"$(sha256sum {q} | cut -d' ' -f1)\" \"$(stat -c %a {q})\" \"$(stat -c %s {q})\" \"$m\"; "
                f"else printf 'FILE {name} ERR\\n'; fi;"
            )
        observed = self.docker_exec(["sh", "-c", " ".join(parts)], timeout=20)
        if observed.get("ok") is not True:
            return None
        boot_val = ""
        files: dict[str, dict[str, Any]] = {}
        for line in str(observed.get("stdout") or "").splitlines():
            if line.startswith("BOOT="):
                boot_val = line[5:].strip()
            elif line.startswith("FILE "):
                fields = line.split()
                if len(fields) == 6:
                    _, fname, sha, mode_str, size_str, mach = fields
                    if (
                        _SHA256_PATTERN.fullmatch(sha) is not None
                        and mode_str.isdigit()
                        and size_str.isdigit()
                        and mach == "183"
                    ):
                        files[fname] = {
                            "ok": True,
                            "sha256": sha,
                            "mode": int(mode_str, 8),
                            "size": int(size_str),
                            "architecture": "arm64",
                        }
                    else:
                        files[fname] = {"ok": False, "error": "install_remote_identity_invalid"}
                elif len(fields) >= 2:
                    files[fields[1]] = {"ok": False, "error": "install_remote_identity_invalid"}
        boot_obs = {
            "ok": True,
            "returncode": 0,
            "stdout": f"{boot_val}\n" if boot_val else "",
            "stderr": "",
        }
        return boot_obs, files

    def _remote_file_identity(
        self,
        remote_path: str,
        *,
        require_arm64_elf: bool,
    ) -> dict[str, Any]:
        if (
            not isinstance(remote_path, str)
            or not remote_path.startswith("/")
            or "\x00" in remote_path
        ):
            return {"ok": False, "error": "install_remote_path_invalid"}
        quoted = shlex.quote(remote_path)
        machine = (
            f"m=$(dd if={quoted} bs=1 skip=18 count=2 2>/dev/null "
            "| od -An -tu2 | tr -d ' '); "
            if require_arm64_elf
            else "m=0; "
        )
        command = (
            "set -eu; "
            f"test -f {quoted}; test ! -L {quoted}; "
            + machine
            + f"printf '%s %s %s %s\\n' \"$(sha256sum {quoted} | cut -d' ' -f1)\" "
            f"\"$(stat -c %a {quoted})\" \"$(stat -c %s {quoted})\" \"$m\""
        )
        observed = self.docker_exec(["sh", "-c", command], timeout=20)
        fields = str(observed.get("stdout") or "").strip().split()
        if (
            observed.get("ok") is not True
            or len(fields) != 4
            or _SHA256_PATTERN.fullmatch(fields[0]) is None
            or not fields[1].isdigit()
            or not fields[2].isdigit()
            or require_arm64_elf and fields[3] != "183"
        ):
            return {"ok": False, "error": "install_remote_identity_invalid"}
        return {
            "ok": True,
            "sha256": fields[0],
            "mode": int(fields[1], 8),
            "size": int(fields[2]),
            "architecture": "arm64" if fields[3] == "183" else None,
        }

    def _installed_daemon_apk_identity(self) -> dict[str, Any]:
        package = self.adb(
            ["shell", "pm", "path", "dev.xenoid.daemon"],
            timeout=15,
        )
        paths = [
            line.removeprefix("package:").strip()
            for line in str(package.get("stdout") or "").splitlines()
            if line.startswith("package:/")
        ]
        if package.get("ok") is not True or len(paths) != 1:
            return {"ok": False, "state": "absent"}
        quoted = shlex.quote(paths[0])
        identity = self.docker_exec(
            [
                "sh",
                "-c",
                "set -eu; "
                f"test -f {quoted}; test ! -L {quoted}; "
                f"printf '%s %s\\n' \"$(sha256sum {quoted} | cut -d' ' -f1)\" "
                f"\"$(stat -c %s {quoted})\"",
            ],
            timeout=20,
        )
        fields = str(identity.get("stdout") or "").strip().split()
        if (
            identity.get("ok") is not True
            or len(fields) != 2
            or _SHA256_PATTERN.fullmatch(fields[0]) is None
            or not fields[1].isdigit()
        ):
            return {"ok": False, "state": "unknown"}
        return {
            "ok": True,
            "state": "installed",
            "sha256": fields[0],
            "size": int(fields[1]),
        }

    def ensure_daemon_runtime_permissions(self) -> dict[str, Any]:
        granted: list[str] = []
        permissions = list(_DAEMON_RUNTIME_PERMISSIONS)
        if self.cfg.google_services_provider == PROVIDER_MICROG:
            permissions.append("org.microg.gms.EXTENDED_ACCESS")
        if type(self).adb is _pkg().RuntimeManager.adb and "adb" not in self.__dict__:
            quoted_perms = " ".join(shlex.quote(p) for p in permissions)
            script = (
                f"for p in {quoted_perms}; do "
                "pm grant --user 0 dev.xenoid.daemon \"$p\" || { printf 'FAIL=%s\\n' \"$p\"; exit 1; }; "
                "done; "
                "dumpsys package dev.xenoid.daemon | grep -q 'ACCESS_BACKGROUND_LOCATION: granted=true' "
                "|| (pm install -r -g /system/priv-app/XenoidDaemon/XenoidDaemon.apk >/dev/null "
                "&& dumpsys package dev.xenoid.daemon | grep -q 'ACCESS_BACKGROUND_LOCATION: granted=true') "
                "|| { printf 'FAIL=android.permission.ACCESS_BACKGROUND_LOCATION\\n'; exit 1; }"
            )
            batch = self.adb(["shell", script], timeout=45)
            if batch.get("ok") is not True:
                failed_perm = permissions[0]
                for line in str(batch.get("stdout") or "").splitlines():
                    if line.startswith("FAIL="):
                        failed_perm = line[5:].strip() or failed_perm
                        break
                return {
                    "ok": False,
                    "error": "daemon_permission_grant_failed",
                    "permission": failed_perm,
                }
            return {"ok": True, "granted": list(permissions)}
        for permission in permissions:
            result = self.adb(
                [
                    "shell",
                    "pm",
                    "grant",
                    "--user",
                    "0",
                    "dev.xenoid.daemon",
                    permission,
                ],
                timeout=15,
            )
            if result.get("ok") is not True:
                return {
                    "ok": False,
                    "error": "daemon_permission_grant_failed",
                    "permission": permission,
                }
            granted.append(permission)
        check = self.adb(
            [
                "shell",
                "dumpsys package dev.xenoid.daemon | grep -q 'ACCESS_BACKGROUND_LOCATION: granted=true' "
                "|| (pm install -r -g /system/priv-app/XenoidDaemon/XenoidDaemon.apk >/dev/null "
                "&& dumpsys package dev.xenoid.daemon | grep -q 'ACCESS_BACKGROUND_LOCATION: granted=true')",
            ],
            timeout=30,
        )
        if check.get("ok") is not True:
            return {
                "ok": False,
                "error": "daemon_permission_grant_failed",
                "permission": "android.permission.ACCESS_BACKGROUND_LOCATION",
            }
        return {"ok": True, "granted": granted}

    def install_daemon(self, apk_path: str) -> dict[str, Any]:
        p = Path(apk_path).expanduser().resolve()
        local = self._local_deploy_identity(p, require_arm64_elf=False)
        if local.get("ok") is not True:
            return local
        installed = self._installed_daemon_apk_identity()
        if (
            installed.get("ok") is True
            and installed.get("sha256") == local["sha256"]
        ):
            permissions = self.ensure_daemon_runtime_permissions()
            if permissions.get("ok") is not True:
                return permissions
            return {
                "ok": True,
                "skipped": True,
                "reason": "digest_match",
                "sha256": local["sha256"],
                "installed": installed,
                "permission": permissions,
            }
        preserved = self._capture_proxy_desired_for_update()
        if preserved.get("ok") is not True:
            return preserved
        guarded = self.quarantine_proxy_for_lifecycle()
        if guarded.get("ok") is not True:
            self._discard_pending_proxy_restore()
            return guarded
        install = self.adb(["install", "-r", str(p)])
        if not install.get("ok"):
            self._discard_pending_proxy_restore()
            return install
        runtime_permissions = self.ensure_daemon_runtime_permissions()
        if runtime_permissions.get("ok") is not True:
            self._discard_pending_proxy_restore()
            return {
                "ok": False,
                "error": "daemon_permission_grant_failed",
                "install": install,
            }
        force_stop = self.adb(
            ["shell", "am", "force-stop", "dev.xenoid.daemon"],
            timeout=15,
        )
        if force_stop.get("ok") is not True:
            self._discard_pending_proxy_restore()
            return {
                "ok": False,
                "error": "daemon_restart_failed",
                "install": install,
            }
        verified = self._installed_daemon_apk_identity()
        if (
            verified.get("ok") is not True
            or verified.get("sha256") != local["sha256"]
        ):
            self._discard_pending_proxy_restore()
            return {
                "ok": False,
                "error": "daemon_apk_digest_mismatch",
                "install": install,
            }
        return {
            "ok": True,
            "changed": True,
            "sha256": local["sha256"],
            "install": install,
            "permission": runtime_permissions,
            "forceStop": force_stop,
            "proxyQuarantine": guarded,
        }

    def _instance_output_path(
        self,
        value: Optional[str],
        default_relative: str,
    ) -> Path:
        state_root = self.context.state_root.resolve()
        candidate = (
            state_root / default_relative
            if value is None
            else Path(value).expanduser()
        )
        if not candidate.is_absolute():
            candidate = state_root / candidate
        resolved = candidate.resolve()
        try:
            resolved.relative_to(state_root)
        except ValueError as exc:
            raise InstanceError(
                "resource_conflict",
                "mutable output path is outside instance state",
            ) from exc
        return resolved

    def fetch_frida(self, version: str = "latest", arch: str = "android-arm64", out_dir: Optional[str] = None) -> dict[str, Any]:
        out = self._instance_output_path(out_dir, "frida")
        out.mkdir(parents=True, exist_ok=True)
        requested = version
        if version == "latest":
            # Pin the server to the local frida CLI version: a minor mismatch
            # (e.g. server 17.2.x vs CLI 17.5.x) breaks app-process injection
            # with dlopen /proc/self/fd errors. Fall back to latest if the
            # CLI version cannot be determined or its tag has no matching asset.
            frida_bin = _pkg().which("frida")
            if frida_bin:
                bounded = _pkg().run_bounded(
                    [frida_bin, "--version"],
                    cwd=self.context.project_root,
                    deadline=_pkg().time.monotonic() + 10.0,
                    project_root=self.context.project_root,
                )
                if bounded.ok:
                    cli_version = (bounded.stdout_tail or bounded.stderr_tail).strip().splitlines()[0].strip()
                    if re.fullmatch(r"\d+\.\d+\.\d+", cli_version):
                        requested = cli_version
        if requested != "latest":
            cached_asset = f"frida-server-{requested}-{arch}.xz"
            cached_xz = out / cached_asset
            if cached_xz.is_file():
                server_path = out / "frida-server"
                temporary_server = out / ".frida-server.tmp"
                try:
                    with lzma.open(cached_xz, "rb") as src, temporary_server.open("wb") as dst:
                        _pkg().shutil.copyfileobj(src, dst)
                    temporary_server.chmod(0o755)
                    temporary_server.replace(server_path)
                    return {
                        "ok": True,
                        "version": requested,
                        "requested": requested,
                        "asset": cached_asset,
                        "xz": str(cached_xz),
                        "path": str(server_path),
                        "cached": True,
                    }
                except (OSError, lzma.LZMAError):
                    temporary_server.unlink(missing_ok=True)
        api = "https://api.github.com/repos/frida/frida/releases/latest" if requested == "latest" else f"https://api.github.com/repos/frida/frida/releases/tags/{requested}"
        try:
            with _pkg().urllib.request.urlopen(api, timeout=30) as resp:
                release = json.loads(resp.read().decode())
            assets = release.get("assets", [])
            selected = None
            for asset in assets:
                name = asset.get("name", "")
                if arch in name and name.endswith(".xz") and "frida-server" in name:
                    selected = asset
                    break
            if not selected:
                if requested != "latest":
                    return self.fetch_frida("latest", arch, out_dir)
                return {"ok": False, "error": f"no frida-server asset for {arch}", "release": release.get("tag_name"), "assetNames": [a.get("name") for a in assets]}
            xz_path = out / selected["name"]
            with _pkg().urllib.request.urlopen(selected["browser_download_url"], timeout=120) as resp, xz_path.open("wb") as f:
                _pkg().shutil.copyfileobj(resp, f)
            server_path = out / "frida-server"
            with lzma.open(xz_path, "rb") as src, server_path.open("wb") as dst:
                _pkg().shutil.copyfileobj(src, dst)
            server_path.chmod(0o755)
            return {"ok": True, "version": release.get("tag_name"), "requested": requested, "asset": selected.get("name"), "xz": str(xz_path), "path": str(server_path)}
        except Exception as e:
            return {"ok": False, "error": str(e), "api": api}

    def install_frida(
        self,
        version: str = "latest",
        arch: str = "android-arm64",
        out_dir: Optional[str] = None,
        remote_path: str = "/data/system/.core/svc.bin",
    ) -> dict[str, Any]:
        fetch = self.fetch_frida(version=version, arch=arch, out_dir=out_dir)
        result: dict[str, Any] = {
            "ok": False,
            "stage": "fetch",
            "fetch": fetch,
            "deploy": None,
            "remotePath": remote_path,
        }
        if not fetch.get("ok"):
            return result

        server_path = fetch.get("path")
        if not isinstance(server_path, str) or not server_path:
            result["fetch"] = {
                **fetch,
                "ok": False,
                "error": "frida-server download returned no install path",
            }
            return result

        deploy = self.deploy_frida(server_path, remote_path)
        result["deploy"] = deploy
        result["path"] = server_path
        result["ok"] = bool(deploy.get("ok"))
        result["stage"] = "complete" if result["ok"] else "deploy"
        return result

    def deploy_frida(self, frida_server_path: str, remote_path: str = "/data/system/.core/svc.bin") -> dict[str, Any]:
        p = Path(frida_server_path).expanduser().resolve()
        if not p.exists():
            return {"ok": False, "error": f"frida-server not found: {p}"}
        staging = "/data/local/tmp/.svc.staging"
        push = self.adb(["push", str(p), staging])
        remote_q = shlex.quote(remote_path)
        remote_dir_q = shlex.quote(str(Path(remote_path).parent))
        move_cmd = f"mkdir -p {remote_dir_q} && chmod 700 {remote_dir_q} && mv -f {shlex.quote(staging)} {remote_q} && chmod 700 {remote_q}"
        move = self.docker_exec(["sh", "-c", move_cmd]) if push.get("ok") else {"ok": False, "skipped": True}
        cleanup = self.adb(["shell", "rm", "-f", staging]) if push.get("ok") else {"ok": False, "skipped": True}
        return {"ok": bool(push.get("ok") and move.get("ok")), "push": push, "move": move, "cleanup": cleanup, "remotePath": remote_path}

    def _deploy_verified_helper(
        self,
        helper_path: str,
        remote_path: str,
        *,
        mode: int = 0o755,
    ) -> dict[str, Any]:
        try:
            local_path = Path(helper_path).expanduser().resolve(strict=True)
        except OSError:
            return {"ok": False, "error": "install_artifact_invalid"}
        local = self._local_deploy_identity(
            local_path,
            require_arm64_elf=True,
        )
        if local.get("ok") is not True:
            return local
        remote = self._remote_file_identity(
            remote_path,
            require_arm64_elf=True,
        )
        if (
            remote.get("ok") is True
            and remote.get("sha256") == local["sha256"]
            and remote.get("size") == local["size"]
            and remote.get("mode") == mode
            and remote.get("architecture") == "arm64"
        ):
            return {
                "ok": True,
                "skipped": True,
                "reason": "digest_mode_architecture_match",
                "sha256": local["sha256"],
                "remotePath": remote_path,
            }
        token = secrets.token_hex(16)
        staging = f"/data/local/tmp/.xenoid-deploy-{token}"
        push = self.adb(["push", str(local_path), staging], timeout=120)
        if push.get("ok") is not True:
            return {
                "ok": False,
                "error": "helper_upload_failed",
                "push": push,
            }
        staged = self._remote_file_identity(
            staging,
            require_arm64_elf=True,
        )
        if (
            staged.get("ok") is not True
            or staged.get("sha256") != local["sha256"]
            or staged.get("size") != local["size"]
            or staged.get("architecture") != "arm64"
        ):
            self.adb(["shell", "rm", "-f", staging], timeout=15)
            return {"ok": False, "error": "helper_upload_digest_mismatch"}
        quoted_staging = shlex.quote(staging)
        quoted_remote = shlex.quote(remote_path)
        quoted_directory = shlex.quote(str(Path(remote_path).parent))
        installed = self.docker_exec(
            [
                "sh",
                "-c",
                "set -eu; "
                f"mkdir -p {quoted_directory}; "
                f"chown 0:0 {quoted_staging}; chmod 0{mode:o} {quoted_staging}; "
                f"mv -f {quoted_staging} {quoted_remote}; sync",
            ],
            timeout=30,
        )
        if installed.get("ok") is not True:
            self.adb(["shell", "rm", "-f", staging], timeout=15)
            return {"ok": False, "error": "helper_install_failed"}
        verified = self._remote_file_identity(
            remote_path,
            require_arm64_elf=True,
        )
        ok = bool(
            verified.get("ok") is True
            and verified.get("sha256") == local["sha256"]
            and verified.get("size") == local["size"]
            and verified.get("mode") == mode
            and verified.get("architecture") == "arm64"
        )
        return {
            "ok": ok,
            "changed": ok,
            "sha256": local["sha256"],
            "remotePath": remote_path,
            **({} if ok else {"error": "helper_install_verification_failed"}),
        }

    def deploy_input_helper(
        self,
        helper_path: str,
        remote_path: str = "/data/local/tmp/xenoid-input",
    ) -> dict[str, Any]:
        return self._deploy_verified_helper(helper_path, remote_path)

    def deploy_hide_helper(
        self,
        helper_path: str,
        remote_path: str = "/data/local/tmp/xenoid-hide-helper",
    ) -> dict[str, Any]:
        return self._deploy_verified_helper(helper_path, remote_path)

    def deploy_netctl_helper(
        self,
        helper_path: str,
        remote_path: str = "/data/local/tmp/xenoid-netctl",
    ) -> dict[str, Any]:
        return self._deploy_verified_helper(helper_path, remote_path)

    def netctl_status(self, ifname: str = "rmnet_data0") -> dict[str, Any]:
        safe_ifname = "".join(c for c in ifname if c.isalnum() or c in "_.:-") or "rmnet_data0"
        cmd = "test -x /data/local/tmp/xenoid-netctl && /data/local/tmp/xenoid-netctl status " + safe_ifname + " || echo '{\"ok\":false,\"error\":\"netctl-helper-missing\"}'"
        r = self.adb(["shell", cmd])
        out: dict[str, Any] = {"ok": bool(r.get("ok")), "adb": r}
        try:
            out["status"] = json.loads(str(r.get("stdout") or "{}"))
            out["ok"] = bool(out["status"].get("ok"))
        except Exception as e:
            out["ok"] = False; out["error"] = str(e)
        return out

    def netctl_set_mac(self, mac: str, ifname: str = "rmnet_data0") -> dict[str, Any]:
        safe_ifname = "".join(c for c in ifname if c.isalnum() or c in "_.:-") or "rmnet_data0"
        safe_mac = "".join(c for c in mac.lower() if c in "0123456789abcdef:")
        cmd = "test -x /data/local/tmp/xenoid-netctl && /data/local/tmp/xenoid-netctl set-mac " + safe_ifname + " " + safe_mac + " || echo '{\"ok\":false,\"error\":\"netctl-helper-missing\"}'"
        r = self.adb(["shell", cmd])
        out: dict[str, Any] = {"ok": bool(r.get("ok")), "adb": r}
        try:
            out["result"] = json.loads(str(r.get("stdout") or "{}"))
            out["ok"] = bool(out["result"].get("ok"))
        except Exception as e:
            out["ok"] = False; out["error"] = str(e)
        return out

    def overlay_status(self) -> dict[str, Any]:
        r = self.adb(["shell", "test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper status-json || echo '{\"ok\":false,\"error\":\"overlay-helper-missing\"}'"])
        out = {"ok": bool(r.get("ok")), "adb": r}
        try:
            out["status"] = json.loads(str(r.get("stdout") or "{}"))
            out["ok"] = bool(out["status"].get("ok"))
        except Exception as e:
            out["ok"] = False; out["error"] = str(e)
        return out

    def overlay_cleanup(self) -> dict[str, Any]:
        cmd = "test -x /system/bin/xenoid-overlay-helper && (nohup /system/bin/xenoid-overlay-helper cleanup >/data/local/tmp/xenoid-overlay-cleanup.log 2>&1 & echo '{\"ok\":true,\"started\":true,\"log\":\"/data/local/tmp/xenoid-overlay-cleanup.log\"}') || echo '{\"ok\":false,\"error\":\"overlay-helper-missing\"}'"
        r = self.adb(["shell", cmd])
        out = {"ok": bool(r.get("ok")), "adb": r}
        try:
            out["result"] = json.loads(str(r.get("stdout") or "{}"))
            out["ok"] = bool(out["result"].get("ok"))
        except Exception as e:
            out["ok"] = False; out["error"] = str(e)
        return out

    def load_frida_script(self, package: str, script_path: str, spawn: bool = False, oneshot: bool = False) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_.]+", package or ""):
            return {"ok": False, "error": f"invalid package name: {package!r}"}
        owned, error = self._owned_container()
        if not owned:
            return {"ok": False, "error": "resource_conflict", "message": error}
        try:
            self.ensure_adb_tunnel()
        except InstanceError as exc:
            return {"ok": False, "error": exc.code, "message": str(exc)}
        frida_bin = _pkg().which("frida")
        if frida_bin is None:
            return {"ok": False, "error": "frida CLI not found; install frida-tools", "fix": "python3 -m pip install frida-tools"}
        script = Path(script_path).expanduser().resolve()
        if not script.exists():
            return {"ok": False, "error": f"script not found: {script}"}
        # -t 30: frida-tools quiet mode exits immediately after _ready when the
        # timeout is 0 (repl.py waits only when _quiet_timeout > 0); scripts with
        # delayed callbacks (self-tests, scan capture) need the linger window.
        cmd = [frida_bin, "-D", self.adb_target, "-q", "-t", "30", "--exit-on-error"]
        if spawn:
            # frida-tools 17 removed --no-pause; --spawn already keeps the
            # process paused until the script is loaded, no extra flag needed.
            cmd += ["-f", package]
        else:
            # Attach by PID: frida -n matches the app *label*, not the process
            # name, so name attach can miss. Resolve via pidof first; fall back
            # to exact ps NAME match (pkg or pkg:subproc) with strict input
            # validation — never substring-grep unsanitized input.
            pid_out = self.adb(["shell", f"pidof {package}"])
            pid = str(pid_out.get("stdout", "")).strip().split()
            if not (pid and pid[0].isdigit()) and re.fullmatch(r"[A-Za-z0-9_.]+", package):
                ps_out = self.adb(["shell", f"ps -A -o PID,NAME | awk '$2 == \"{package}\" || index($2, \"{package}:\") == 1 {{print $1; exit}}'"])
                pid = str(ps_out.get("stdout", "")).strip().split()
            if pid and pid[0].isdigit():
                cmd += ["-p", pid[0]]
            else:
                cmd += ["-n", package]
        cmd += ["-l", str(script)]
        if not oneshot:
            # Production default: keep the script resident after the CLI exits.
            # Without this the REPL unload on exit removes every hook.
            cmd += ["--eternalize"]
        try:
            # stdin=DEVNULL: frida REPL exits on EOF after script load (one-shot,
            # deterministic under TTY and non-TTY alike). Timeout must exceed -t.
            proc = _pkg().run(cmd, timeout=45, stdin=_pkg().subprocess.DEVNULL)
        except Exception as e:
            return {"ok": False, "error": str(e), "command": cmd}
        result = {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr, "command": cmd, "eternalized": not oneshot}
        # Hook-hit evidence: the script's self-test invokes the hooked File.exists
        # and SystemProperties.get and logs whether the JS replacements fired.
        st = [line for line in (proc.stdout or "").splitlines() if "[xenoid-selftest]" in line]
        result["selfTest"] = st[-1].strip() if st else None
        result["hooksProven"] = any("fileHit=true" in line and "propHit=true" in line for line in st)
        return result

    def deploy_profile_helper(
        self,
        helper_path: str,
        remote_path: str = "/data/local/tmp/xenoid-profile-helper",
    ) -> dict[str, Any]:
        return self._deploy_verified_helper(helper_path, remote_path)

    def _pinned_artifact_object(
        self,
        target: str,
        artifact_records: Any,
        *,
        output_path: Optional[str] = None,
    ) -> tuple[Optional[Path], Optional[dict[str, Any]], Optional[str]]:
        values = (
            list(artifact_records.values())
            if isinstance(artifact_records, Mapping)
            else list(artifact_records)
            if isinstance(artifact_records, (list, tuple))
            else []
        )
        record = next(
            (
                dict(value)
                for value in values
                if isinstance(value, Mapping) and value.get("target") == target
            ),
            None,
        )
        if record is None:
            return None, None, "journal_artifact_unavailable"
        outputs = record.get("outputs")
        if not isinstance(outputs, list):
            return None, None, "journal_artifact_unavailable"
        selected = next(
            (
                dict(output)
                for output in outputs
                if isinstance(output, Mapping)
                and (
                    output_path is None
                    or output.get("path") == output_path
                )
            ),
            None,
        )
        if selected is None:
            return None, None, "journal_artifact_unavailable"
        digest = selected.get("sha256")
        size = selected.get("size")
        if (
            not isinstance(digest, str)
            or _SHA256_PATTERN.fullmatch(digest) is None
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size < 0
        ):
            return None, None, "journal_artifact_unavailable"
        path = (
            self.context.project_root
            / ".xenoid"
            / "cache"
            / "artifacts"
            / "objects"
            / "sha256"
            / digest
        )
        try:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or info.st_uid != _pkg().os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size != size
                or hashlib.sha256(path.read_bytes()).hexdigest() != digest
            ):
                raise OSError
        except OSError:
            return None, None, "journal_artifact_unavailable"
        return path, selected, None

    def deploy_components(
        self,
        mapping: Mapping[str, Any],
        artifact_records: Any = None,
        expected_container_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Deploy only planner-selected, digest-pinned live components."""
        if not isinstance(mapping, Mapping):
            return {"ok": False, "error": "component_action_invalid"}
        container, error = self._owned_container_record()
        if container is None:
            return {
                "ok": False,
                "error": "convergence_state_conflict",
                "message": error,
            }
        container_id = str(container.get("Id") or "")
        if (
            expected_container_id is not None
            and container_id != expected_container_id
        ):
            return {
                "ok": False,
                "error": "convergence_state_conflict",
                "message": "component deployment runtime differs from the journal",
            }
        results: dict[str, Any] = {}
        for name, raw_action in mapping.items():
            if not isinstance(name, str):
                return {"ok": False, "error": "component_action_invalid"}
            action = (
                str(raw_action)
                if isinstance(raw_action, str)
                else str(raw_action.get("action") or "")
                if isinstance(raw_action, Mapping)
                else ""
            )
            if action in {"", "none", "reuse", "inspect"}:
                results[name] = {"ok": True, "skipped": True}
                continue
            details = dict(raw_action) if isinstance(raw_action, Mapping) else {}
            if name == "daemon":
                output_path = str(
                    details.get("outputPath")
                    or "daemon/app/build/outputs/apk/debug/app-debug.apk"
                )
                artifact, _, artifact_error = self._pinned_artifact_object(
                    "daemon",
                    artifact_records,
                    output_path=output_path,
                )
                if artifact_error is not None or artifact is None:
                    results[name] = {"ok": False, "error": artifact_error}
                else:
                    try:
                        with tempfile.TemporaryDirectory(
                            prefix="xenoid-daemon-install-"
                        ) as temporary:
                            staged_apk = Path(temporary) / "xenoid-daemon.apk"
                            _pkg().shutil.copyfile(artifact, staged_apk)
                            staged_apk.chmod(0o600)
                            installed = self.install_daemon(str(staged_apk))
                    except OSError:
                        installed = {"ok": False}
                    results[name] = (
                        {"ok": True, "installed": True}
                        if installed.get("ok") is True
                        else {"ok": False, "error": "daemon_install_failed"}
                    )
                continue
            if name in {"rootd", "proxySandbox"}:
                # These owners deploy their pinned bytes while reconciling the
                # authenticated control plane/proxy host transaction.
                results[name] = {
                    "ok": True,
                    "deferred": True,
                    "owner": "control-plane" if name == "rootd" else "proxy",
                }
                continue
            defaults = _CONVERGENCE_REMOTE_ARTIFACTS.get(name)
            if defaults is None:
                results[name] = {
                    "ok": False,
                    "error": "component_action_unsupported",
                }
                continue
            default_output, default_remote, default_mode = defaults
            output_path = str(details.get("outputPath") or default_output)
            remote_path = str(details.get("remotePath") or default_remote)
            artifact, output, artifact_error = self._pinned_artifact_object(
                name,
                artifact_records,
                output_path=output_path,
            )
            if artifact_error is not None or artifact is None or output is None:
                results[name] = {"ok": False, "error": artifact_error}
                continue
            mode_value = output.get("mode")
            try:
                expected_mode = (
                    int(mode_value, 8)
                    if isinstance(mode_value, str)
                    else int(mode_value)
                )
            except (TypeError, ValueError):
                expected_mode = default_mode
            results[name] = self._deploy_verified_helper(
                str(artifact),
                remote_path,
                mode=expected_mode,
            )
        ok = all(
            isinstance(result, Mapping) and result.get("ok") is True
            for result in results.values()
        )
        if not ok:
            self._discard_pending_proxy_restore()
        return {
            "ok": ok,
            "containerId": container_id,
            "components": results,
            **({} if ok else {"error": "component_deploy_failed"}),
        }

    @staticmethod
    def _convergence_action_name(action: Any) -> str:
        if isinstance(action, str):
            return action
        if isinstance(action, Mapping):
            value = action.get("action") or action.get("state") or action.get("step")
            return str(value) if isinstance(value, str) else ""
        return ""

    def _control_plane_record_path(self) -> Path:
        return self.context.state_root / _CONTROL_PLANE_RECORD

    def _read_control_plane_record(self) -> Optional[dict[str, Any]]:
        """Return the last accepted control-plane marker, or None.

        The marker binds the container ID and its ``State.StartedAt`` at the
        time the control plane (rootd, daemon bootstrap, adb transport) was last
        fully accepted. A mismatch means the container was (re)started since,
        so rootd/adbd/bootstrap must be re-established.
        """
        try:
            raw = json.loads(self._control_plane_record_path().read_text())
        except (OSError, ValueError):
            return None
        if (
            not isinstance(raw, dict)
            or raw.get("schema") != _CONTROL_PLANE_SCHEMA
            or not isinstance(raw.get("containerId"), str)
            or not isinstance(raw.get("startedAt"), str)
        ):
            return None
        return raw

    def record_control_plane_ready(self) -> dict[str, Any]:
        """Persist the accepted control-plane marker for the running container.

        Best-effort: a failed write only means the next ``up`` re-runs the
        idempotent control-plane recovery, never an incorrect skip.
        """
        container, _ = self._owned_container_record()
        if container is None:
            return {"ok": False, "error": "instance container does not exist"}
        container_id = str(container.get("Id") or "")
        runtime_state = container.get("State")
        started_at = (
            str(runtime_state.get("StartedAt") or "")
            if isinstance(runtime_state, Mapping)
            else ""
        )
        if (
            re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or runtime_state is None
            or runtime_state.get("Running") is not True
            or not started_at
        ):
            return {"ok": False, "error": "control_plane_runtime_not_running"}
        payload = (
            json.dumps(
                {
                    "schema": _CONTROL_PLANE_SCHEMA,
                    "containerId": container_id,
                    "startedAt": started_at,
                },
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("ascii")
        try:
            self.context.state_root.mkdir(parents=True, mode=0o700, exist_ok=True)
            path = self._control_plane_record_path()
            fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=self.context.state_root)
            try:
                _pkg().os.fchmod(fd, 0o600)
                with _pkg().os.fdopen(fd, "wb", closefd=True) as stream:
                    stream.write(payload)
                    stream.flush()
                    _pkg().os.fsync(stream.fileno())
                _pkg().os.replace(temporary, path)
            finally:
                if _pkg().os.path.exists(temporary):
                    _pkg().os.unlink(temporary)
        except OSError as exc:
            return {"ok": False, "error": "control_plane_record_write_failed", "detail": str(exc)[:200]}
        return {"ok": True, "containerId": container_id, "startedAt": started_at}

    def reconcile_control_plane(
        self,
        expected_container_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Run bounded bootstrap, clean inspection state, and verify the storage sentinel."""
        result = self.reconcile_bootstrap()
        if (
            result.get("transportReady") is not True
            or result.get("controlReady") is not True
        ):
            return result
        host_cleanup = self._cleanup_host_generated_frida_scripts()
        if host_cleanup.get("ok") is not True:
            return {
                **result,
                "ok": False,
                "error": str(
                    host_cleanup.get("error") or "inspection_host_cleanup_failed"
                ),
                "hostFridaCleanup": host_cleanup,
            }
        restarted = False
        client = self.daemon_client(timeout=120.0)
        inspected = client.inspection_status(timeout=120.0)
        if inspected.get("ok") is not True:
            return {
                **result,
                "ok": False,
                "error": str(
                    inspected.get("error") or "inspection_status_unavailable"
                ),
                "inspection": inspected,
            }
        if inspected.get("inspectionClean") is not True:
            if (
                inspected.get("processesActive") is True
                or inspected.get("artifactsPresent") is True
                or inspected.get("caOverlayPresent") is True
            ):
                stopped = client.frida_stop()
                inspected = client.inspection_status(timeout=120.0)
                if (
                    not isinstance(stopped, Mapping)
                    or stopped.get("ok") is not True
                    or inspected.get("ok") is not True
                    or inspected.get("processesActive") is True
                    or inspected.get("artifactsPresent") is True
                    or inspected.get("caOverlayPresent") is True
                ):
                    return {
                        **result,
                        "ok": False,
                        "error": "inspection_cleanup_incomplete",
                        "inspection": inspected,
                    }
            if inspected.get("restartRequired") is True:
                target_id = expected_container_id
                if target_id is None:
                    owned, owned_error = self._owned_container_record()
                    if not isinstance(owned, Mapping) or not isinstance(
                        owned.get("Id"), str
                    ):
                        return {
                            **result,
                            "ok": False,
                            "error": "convergence_state_conflict",
                            "message": owned_error,
                        }
                    target_id = str(owned["Id"])
                quiesced = self.quiesce_owned_container(
                    expected_container_id=target_id
                )
                if quiesced.get("ok") is not True:
                    return {
                        **result,
                        "ok": False,
                        "error": str(
                            quiesced.get("error") or "inspection_restart_stop_failed"
                        ),
                        "inspectionQuiesce": quiesced,
                    }
                started = self.start_owned_container(
                    expected_container_id=target_id,
                    wait=True,
                )
                if started.get("ok") is not True:
                    return {
                        **result,
                        "ok": False,
                        "error": str(
                            started.get("error") or "inspection_restart_start_failed"
                        ),
                        "inspectionStart": started,
                    }
                restarted = True
                result = self.reconcile_bootstrap()
                if (
                    result.get("transportReady") is not True
                    or result.get("controlReady") is not True
                ):
                    return {
                        **result,
                        "ok": False,
                        "inspectionRestarted": True,
                    }
                inspected = self.daemon_client(timeout=120.0).inspection_status(
                    timeout=120.0
                )
            if (
                inspected.get("ok") is not True
                or inspected.get("inspectionClean") is not True
            ):
                return {
                    **result,
                    "ok": False,
                    "error": (
                        "inspection_artifacts_present"
                        if inspected.get("ok") is True
                        else str(
                            inspected.get("error") or "inspection_status_unavailable"
                        )
                    ),
                    "inspection": inspected,
                    "inspectionRestarted": restarted,
                }
        sentinel = self.data_sentinel(create=False)
        if sentinel.get("ok") is not True:
            sentinel = self.data_sentinel(create=True)
            if sentinel.get("ok") is not True:
                return {
                    **result,
                    "ok": False,
                    "error": "storage_sentinel_create_failed",
                }
            sentinel = self.data_sentinel(create=False)
        if sentinel.get("ok") is not True:
            return {
                **result,
                "ok": False,
                "error": "storage_sentinel_unverified",
            }
        return {
            **result,
            "storageSentinel": {"verified": True},
            "inspection": inspected,
            "inspectionRestarted": restarted,
            "hostFridaCleanup": host_cleanup,
        }

    def reconcile_identity(
        self,
        action: Any,
        regeneration_capability: Any = None,
    ) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        if name in {"none", "reuse", "inspect", "matching"}:
            status = self.device_identity_status()
            return {
                "ok": status.get("ok") is True,
                "skipped": True,
                "identity": status,
            }
        if regeneration_capability is not None and not isinstance(
            regeneration_capability,
            Mapping,
        ):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        details = dict(action) if isinstance(action, Mapping) else {}
        profile = details.get("profile")
        client = self.daemon_client()
        try:
            identity = _pkg().DeviceIdentityStore(self.context).load()
        except IdentityError as exc:
            return {"ok": False, "error": exc.code}
        if identity is not None and identity.get("pendingProfile") is not None:
            profile = identity["pendingProfile"]
        if not isinstance(profile, Mapping):
            dumped = client.profile_helper_dump()
            raw_profile = (
                dumped.get("stdout")
                if isinstance(dumped, Mapping)
                and dumped.get("ok") is True
                else None
            )
            if (
                isinstance(raw_profile, str)
                and 0 < len(raw_profile.encode("utf-8")) <= 256 * 1024
            ):
                try:
                    profile = json.loads(raw_profile)
                except (UnicodeError, json.JSONDecodeError):
                    profile = None
            if (
                not isinstance(profile, Mapping)
                or profile.get("schema") != "dev.xenoid.fingerprint/v1"
            ):
                canonical = resolve_archetype_path(
                    getattr(self.cfg, "device_archetype", DEFAULT_ARCHETYPE),
                    self.context.project_root,
                )
                try:
                    info = canonical.lstat()
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or not 0 < info.st_size <= 256 * 1024
                    ):
                        raise OSError("canonical device profile is unsafe")
                    profile = json.loads(canonical.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError):
                    profile = None
            if (
                not isinstance(profile, Mapping)
                or profile.get("schema") != "dev.xenoid.fingerprint/v1"
            ):
                return {
                    "ok": False,
                    "error": "device_profile_required",
                    "message": "identity convergence requires the canonical Raven profile",
                }
        try:
            from ..device_identity import converge_instance_identity

            result = converge_instance_identity(
                self.context,
                self,
                client,
                profile,
                rotate_stable=False,
            )
        except (IdentityError, InstanceError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "device_identity_apply_failed"),
            }
        if result.get("ok") is True:
            created_sentinel = self.data_sentinel(create=True)
            if created_sentinel.get("ok") is not True:
                return {
                    "ok": False,
                    "error": "storage_sentinel_create_failed",
                }
            verified_sentinel = self.data_sentinel(create=False)
            if verified_sentinel.get("ok") is not True:
                return {
                    "ok": False,
                    "error": "storage_sentinel_unverified",
                }
            result["storageSentinel"] = {
                "created": True,
                "verified": True,
            }
        return result

    def reconcile_location(
        self,
        action: Any,
        regeneration_capability: Any = None,
    ) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        if name in {"none", "reuse", "inspect", "matching"}:
            return {"ok": True, "skipped": True}
        if regeneration_capability is not None and not isinstance(
            regeneration_capability,
            Mapping,
        ):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        try:
            from ..cellular import encode_profile_v1
            from ..location import (
                STAGE_SCHEMA,
                LocationError,
                LocationStateStore,
                convergence_action,
                location_runtime_epoch,
                masked_android_status,
                public_summary,
            )

            store = LocationStateStore(self.context.state_root, self.cfg.network_dns_servers)
            state, _ = store.sync_data_call_dns()
            if state is None:
                return {"ok": False, "error": "location_state_missing"}
            if state.get("active") is None and state.get("pending") is None:
                state, _ = store.set_desired(str(state["desiredCountry"]))
            container_id = self.location_runtime_container_id()
            if container_id is None:
                return {"ok": False, "error": "location_runtime_invalid"}
            epoch = location_runtime_epoch(container_id)
            client = self.daemon_client()
            for _ in range(8):
                state = store.load()
                if state is None:
                    raise LocationError("location_state_missing")
                try:
                    android = client.location_status(timeout=10.0)
                except Exception:
                    android = None
                decision = convergence_action(state, android, epoch)
                step = str(decision.get("step") or "")
                if step == "noop":
                    return {
                        "ok": True,
                        "identity": public_summary(state),
                        "android": masked_android_status(android),
                    }
                if step == "resume":
                    store.mark_restarted(epoch)
                    continue
                if step == "stage":
                    profile = store.target_profile(state)
                    request = {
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
                    staged = client.location_stage(request)
                    if staged.get("ok") is not True:
                        return {"ok": False, "error": "location_stage_failed"}
                    pending = state.get("pending")
                    if isinstance(pending, Mapping) and pending.get("phase") == "new":
                        store.mark_staged(epoch)
                    if decision.get("recreate") is True:
                        current = store.load()
                        pending = current.get("pending") if isinstance(current, Mapping) else None
                        if isinstance(pending, Mapping) and pending.get("phase") == "staged":
                            store.arm_restart()
                        return {
                            "ok": False,
                            "error": "convergence_live_resolution_conflict",
                            "message": "location still requires the planner-authorized runtime replacement",
                        }
                    continue
                if step == "verify":
                    if decision.get("restage"):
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
                    digest = store.target_profile(state)["identityDigest"]
                    verified = client.location_verify(digest, epoch)
                    if (
                        verified.get("ok") is not True
                        or verified.get("verified") is not True
                    ):
                        return {
                            "ok": False,
                            "error": "location_identity_unverified",
                        }
                    if decision.get("promote"):
                        store.promote(epoch)
                    else:
                        store.mark_validated(epoch)
                    continue
                if step in {"bootstrap", "recreate"}:
                    return {
                        "ok": False,
                        "error": "convergence_live_resolution_conflict",
                    }
                return {"ok": False, "error": "location_phase_invalid"}
            return {"ok": False, "error": "location_convergence_failed"}
        except (LocationError, InstanceError) as exc:
            return {
                "ok": False,
                "error": getattr(exc, "code", "location_convergence_failed"),
            }

    def reconcile_keybox(self, action: Any) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        try:
            status = self.daemon_client().keybox_status(timeout=20.0)
        except Exception:
            return {"ok": False, "error": "keybox_daemon_unavailable"}
        if name in {"none", "reuse", "inspect", "matching"}:
            return {**status, "skipped": True}
        return status

    def reconcile_camera(self, action: Any) -> dict[str, Any]:
        name = self._convergence_action_name(action)
        try:
            client = self.daemon_client()
            if name in {"apply", "reconcile", "drift"}:
                applied = client.camera_apply()
                if applied.get("ok") is not True:
                    return applied
            else:
                applied = {"ok": True, "skipped": True}
            status = client.camera_status(timeout=20.0)
        except Exception:
            return {"ok": False, "error": "camera_daemon_unavailable"}
        return {
            **status,
            "apply": applied,
            "ok": status.get("ok") is True,
        }
