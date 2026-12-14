from __future__ import annotations

import base64
import concurrent.futures
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import time
import stat
from typing import Any, Iterator, Mapping, Optional, Sequence

from .process import run_bounded
from .util import bounded_timeout, run


SCHEMA = "dev.xenoid.shared-protection/v2"
LEGACY_V1_SCHEMA = "dev.xenoid.shared-protection/v1"
EBPF_SCHEMA = "dev.xenoid.ebpf-deployment/v2"
LEGACY_V1_EBPF_SCHEMA = "dev.xenoid.ebpf-deployment/v1"
TRANSITION_SCHEMA = "dev.xenoid.protection-transition/v2"
TRANSITION_PHASES = (
    "prepared",
    "old-unloaded",
    "candidate-loaded",
    "accepted",
    "rolling-back",
)
STATE_PARENT = "/var/lib/xenoid"
STATE_PATH = "/var/lib/xenoid/shared-protection/v2.json"
LEGACY_V1_STATE_PATH = "/var/lib/xenoid/shared-protection/v1.json"
TRANSITION_PATH = "/var/lib/xenoid/shared-protection/transition-v2.json"
STATE_DIRECTORY = "/var/lib/xenoid/shared-protection"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROGRAM_TAG = re.compile(r"[0-9a-f]{16}")
_BUILD_ID = re.compile(r"[0-9a-f]{40}")
_RESOURCE_TAG = re.compile(r"[0-9a-f]{12}")
_INSTANCE_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)

KMOD_MODULES = ("xenoid_kmod",)
_VALID_V2_STATFS_ABIS = ("path_void", "path_int", "vfsmount_void", "vfsmount_int")
KMOD_PROBES = (
    "security_netlink_send",
    "binder_transaction",
    "vfs_statfs",
    "iterate_dir",
    "meminfo_proc_show",
    "show_interrupts",
    "int_seq_next",
    "show_softirqs",
    "diskstats_show",
)
EBPF_LINKS = (
    "fileOpen",
    "inodeGetattr",
    "inodePermission",
    "inodeReadlink",
    "socketCreate",
    "ptraceAccessCheck",
    "pathUnlink",
    "pathRmdir",
    "pathRename",
    "unameEntry",
    "unameReturn",
)
EBPF_MAPS = ("denyCount", "policyIdentity", "runtimeScopes", "runtimeCgroups")
STATFS_FSID_LEAF = "/data/local/tmp/xenoid-profile/statfs_fsid"
STATFS_FSID_PARAM = "/sys/module/xenoid_kmod/parameters/statfs_fsid"
STATFS_FSID_RESET_PARAM = "/sys/module/xenoid_kmod/parameters/statfs_fsid_reset"
RUNTIME_SCOPE_PARAM = "/sys/module/xenoid_kmod/parameters/runtime_scope"
EBPF_PROBES = ("linkInventory", "unregisteredScopeAllow", "registeredScopeDeny", "hostPrivilegedAllow", "androidSecondUserDeny")
_LEGACY_EBPF_PROBES = ("linkInventory", "unprivilegedDeny")
_LEGACY_ATTACH_MODES = ("lsm", "fmod_ret", "kprobe")
LEGACY_V1_INVENTORY = {
    "modules": ["xenoid_kmod"],
    "links": ["path", "selinuxPermission", "unameEntry", "unameReturn"],
    "maps": ["denyCount", "policyIdentity"],
    "probes": [
        "security_socket_create",
        "security_netlink_send",
        "binder_transaction",
        "vfs_statfs",
        "iterate_dir",
        "meminfo_proc_show",
        "show_interrupts",
        "int_seq_next",
        "show_softirqs",
        *_LEGACY_EBPF_PROBES,
    ],
}


def _decode_program_tags(value: Any, *, legacy: bool = False) -> Optional[dict[str, str]]:
    if legacy:
        if (
            isinstance(value, dict)
            and set(value) == set(LEGACY_V1_INVENTORY["links"])
            and all(isinstance(tag, str) and _PROGRAM_TAG.fullmatch(tag) for tag in value.values())
        ):
            return dict(value)
        if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
            return None
        # v1 serialized four consecutive tags in its fixed link order.
        return {
            name: value[index * 16 : (index + 1) * 16]
            for index, name in enumerate(LEGACY_V1_INVENTORY["links"])
        }
    if (
        isinstance(value, dict)
        and set(value) == set(EBPF_LINKS)
        and all(isinstance(tag, str) and _PROGRAM_TAG.fullmatch(tag) for tag in value.values())
    ):
        return dict(value)
    return None


class SharedProtectionError(RuntimeError):
    def __init__(self, code: str, message: Optional[str] = None):
        super().__init__(message or code)
        self.code = code


@dataclass(frozen=True)
class ProtectionInputs:
    engine_id: str
    kernel_digest: str
    kmod_input_digest: str
    ebpf_input_digest: str
    expected_digest: str


@dataclass(frozen=True)
class RuntimeInventory:
    active_count: int
    sibling_active: bool
    inventory_digest: str
    inventory_count: int


@dataclass(frozen=True)
class BuildArtifacts:
    transaction: str
    kmod_build_id: str
    kmod_sha256: str
    ebpf_sha256: str


class SharedProtectionManager:
    """One deployment owner for protection shared by a Docker engine host.

    The RuntimeManager adapter supplies the selected Docker/Colima/SSH transport,
    the engine-host lock, and bounded command execution. Public results contain
    only safe codes, counts, logical inventory names, and content digests.
    """

    def __init__(self, runtime: Any):
        self.runtime = runtime
        self.project_root = Path(runtime.context.project_root)

    @staticmethod
    def _canonical(value: Any) -> bytes:
        return json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")

    @classmethod
    def _digest(cls, value: Any) -> str:
        return hashlib.sha256(cls._canonical(value)).hexdigest()

    @staticmethod
    def _safe_error(exc: BaseException, fallback: str) -> str:
        code = getattr(exc, "code", None)
        return code if isinstance(code, str) and code.startswith("shared_protection_") else fallback

    def _source_digest(self, relative_paths: Sequence[str]) -> str:
        entries: list[dict[str, Any]] = []
        root = self.project_root.resolve(strict=True)
        for relative in sorted(set(relative_paths)):
            path = self.project_root / relative
            descriptor: Optional[int] = None
            try:
                parent = path.parent.resolve(strict=True)
                parent.relative_to(root)
                initial = path.lstat()
                if (
                    not stat.S_ISREG(initial.st_mode)
                    or initial.st_nlink != 1
                    or path.is_symlink()
                ):
                    raise SharedProtectionError(
                        "shared_protection_source_invalid"
                    )
                descriptor = os.open(
                    path,
                    os.O_RDONLY
                    | os.O_CLOEXEC
                    | getattr(os, "O_NOFOLLOW", 0),
                )
                opened = os.fstat(descriptor)
                identity = (
                    opened.st_dev,
                    opened.st_ino,
                    opened.st_size,
                    opened.st_mtime_ns,
                    opened.st_mode,
                    opened.st_nlink,
                )
                if identity != (
                    initial.st_dev,
                    initial.st_ino,
                    initial.st_size,
                    initial.st_mtime_ns,
                    initial.st_mode,
                    initial.st_nlink,
                ):
                    raise SharedProtectionError(
                        "shared_protection_source_invalid"
                    )
                digest = hashlib.sha256()
                size = 0
                while True:
                    chunk = os.read(descriptor, 1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > 32 * 1024 * 1024:
                        raise SharedProtectionError(
                            "shared_protection_source_invalid"
                        )
                    digest.update(chunk)
                final = os.fstat(descriptor)
                if identity != (
                    final.st_dev,
                    final.st_ino,
                    final.st_size,
                    final.st_mtime_ns,
                    final.st_mode,
                    final.st_nlink,
                ) or size != opened.st_size:
                    raise SharedProtectionError(
                        "shared_protection_source_changed"
                    )
                entries.append(
                    {
                        "path": relative,
                        "mode": stat.S_IMODE(opened.st_mode),
                        "size": size,
                        "sha256": digest.hexdigest(),
                    }
                )
            except SharedProtectionError:
                raise
            except (OSError, ValueError) as exc:
                raise SharedProtectionError(
                    "shared_protection_source_invalid"
                ) from exc
            finally:
                if descriptor is not None:
                    os.close(descriptor)
        return self._digest(entries)

    def _docker_identity(self) -> str:
        command = [
            *self.runtime.docker_base_cmd(),
            "info",
            "--format",
            "{{.ID}}|{{.ServerVersion}}|{{.OSType}}|{{.Architecture}}|{{.Driver}}",
        ]
        proc = run(command, timeout=30, env=self.runtime.docker_env())
        value = (proc.stdout or "").strip()
        if proc.returncode != 0 or not value or len(value) > 1024:
            raise SharedProtectionError("shared_protection_engine_unavailable")
        endpoint = str(self.runtime.docker_endpoint_host() or "local")
        transport = (
            "ssh"
            if endpoint.startswith("ssh://")
            else "tcp"
            if endpoint.startswith("tcp://")
            else "colima"
            if self.runtime.should_use_colima()
            else "local"
        )
        if transport == "tcp":
            raise SharedProtectionError("shared_protection_engine_unavailable")
        return self._digest({"docker": value})

    def _engine_facts(self) -> dict[str, str]:
        script = r'''
set -eu
sha_stream() { sha256sum | cut -d ' ' -f 1; }
file_hash() { if [ -r "$1" ] && [ -f "$1" ]; then resolved=$(readlink -f -- "$1") && [ -f "$resolved" ] && sha256sum "$resolved" | cut -d ' ' -f 1; else printf missing; fi; }
kernel=$(uname -r)
printf 'kernelReleaseSha256=%s\n' "$(printf %s "$kernel" | sha_stream)"
if [ -r /proc/config.gz ]; then config=$(gzip -cd /proc/config.gz | sha_stream); elif [ -r "/boot/config-$kernel" ]; then config=$(file_hash "/boot/config-$kernel"); else config=missing; fi
printf 'kernelConfigSha256=%s\n' "$config"
printf 'btfSha256=%s\n' "$(file_hash /sys/kernel/btf/vmlinux)"
lsm_active=0
if [ -r /sys/kernel/security/lsm ]; then
    lsm_hash=$(cat /sys/kernel/security/lsm | sha_stream)
    case ",$(tr -d '\n' < /sys/kernel/security/lsm)," in *,bpf,*) lsm_active=1 ;; esac
else
    lsm_hash=missing
fi
printf 'bpfLsmSha256=%s\n' "$lsm_hash"
printf 'bpfLsmActive=%s\n' "$lsm_active"
'''
        proc = self.runtime._engine_host_shell(script, timeout=60)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_engine_unavailable")
        facts: dict[str, str] = {}
        lsm_active = "0"
        for line in (proc.stdout or "").splitlines():
            key, separator, value = line.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]+", key):
                continue
            if key == "bpfLsmActive":
                lsm_active = value
                continue
            if value != "missing" and _SHA256.fullmatch(value) is None:
                raise SharedProtectionError("shared_protection_engine_probe_invalid")
            facts[key] = value
        expected = {
            "kernelReleaseSha256",
            "kernelConfigSha256",
            "btfSha256",
            "bpfLsmSha256",
        }
        if set(facts) != expected:
            raise SharedProtectionError("shared_protection_engine_probe_invalid")
        if facts["btfSha256"] == "missing" or facts["bpfLsmSha256"] == "missing" or lsm_active != "1":
            raise SharedProtectionError("shared_protection_lsm_unavailable")
        return facts

    def inputs(self) -> ProtectionInputs:
        engine_id = self._docker_identity()
        facts = self._engine_facts()
        kernel_digest = self._digest(
            {
                key: facts[key]
                for key in (
                    "kernelReleaseSha256",
                    "kernelConfigSha256",
                    "btfSha256",
                    "bpfLsmSha256",
                )
            }
        )
        # Only artifact-defining inputs belong in the deployment digests.
        # Build orchestration (build/load scripts, tool versions, headers,
        # Module.symvers, kallsyms) is verified through the artifact sha256
        # and build-id at publish/install time; binding it here would force a
        # pointless kmod/eBPF replacement on every tool or script change.
        kmod_source = self._source_digest(
            (
                "native/xenoid-kmod/Makefile",
                "native/xenoid-kmod/xenoid_kmod.c",
                "native/xenoid-kmod/xenoid_telemetry.h",
                "native/xenoid-kmod/xenoid_dirent.h",
            )
        )
        ebpf_source = self._source_digest(
            (
                "native/xenoid-ebpf/Makefile",
                "native/xenoid-ebpf/loader.c",
                "native/xenoid-ebpf/xenoid_pathhide.bpf.c",
            )
        )
        kmod_input = self._digest(
            {
                "engineId": engine_id,
                "kernelDigest": kernel_digest,
                "sourceSha256": kmod_source,
                "modules": list(KMOD_MODULES),
                "probes": list(KMOD_PROBES),
            }
        )
        ebpf_input = self._digest(
            {
                "engineId": engine_id,
                "kernelDigest": kernel_digest,
                "sourceSha256": ebpf_source,
                "attachModes": ["lsm"],
                "links": list(EBPF_LINKS),
                "maps": list(EBPF_MAPS),
                "probes": list(EBPF_PROBES),
            }
        )
        expected_digest = self._deployment_digest(
            engine_id,
            kernel_digest,
            kmod_input,
            ebpf_input,
        )
        return ProtectionInputs(
            engine_id=engine_id,
            kernel_digest=kernel_digest,
            kmod_input_digest=kmod_input,
            ebpf_input_digest=ebpf_input,
            expected_digest=expected_digest,
        )

    @classmethod
    def _deployment_digest(
        cls,
        engine_id: str,
        kernel_digest: str,
        kmod_input: str,
        ebpf_input: str,
        inventory: Optional[Mapping[str, Any]] = None,
        *,
        schema: str = SCHEMA,
    ) -> str:
        return cls._digest(
            {
                "schema": schema,
                "engineId": engine_id,
                "kernelDigest": kernel_digest,
                "kmodInputDigest": kmod_input,
                "ebpfInputDigest": ebpf_input,
                "inventory": (
                    dict(inventory)
                    if inventory is not None
                    else {
                        "modules": list(KMOD_MODULES),
                        "links": list(EBPF_LINKS),
                        "maps": list(EBPF_MAPS),
                        "probes": [*KMOD_PROBES, *EBPF_PROBES],
                    }
                ),
            }
        )

    @staticmethod
    def _last_json(stdout: str) -> dict[str, Any]:
        for line in reversed(stdout.splitlines()):
            value = line.strip()
            if not value.startswith("{") or not value.endswith("}"):
                continue
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
        return {}

    def _run_script(self, command: list[str], *, timeout: int = 1200) -> dict[str, Any]:
        capability = self.runtime._shared_protection_capability
        environment = self.runtime.docker_env()
        if (
            isinstance(capability, str)
            and _SHA256.fullmatch(capability) is not None
        ):
            environment["XENOID_SHARED_PROTECTION_CAPABILITY"] = capability
        else:
            environment.pop("XENOID_SHARED_PROTECTION_CAPABILITY", None)
        seconds = bounded_timeout(float(timeout)) or float(timeout)
        proc = run_bounded(
            command,
            cwd=self.project_root,
            deadline=time.monotonic() + max(0.001, seconds),
            cancelled=getattr(self.runtime, "cancellation_event", None),
            env=environment,
            project_root=self.project_root,
            known_values=(capability,) if capability else (),
        )
        result = self._last_json(proc.stdout_tail or "")
        if proc.state == "timed_out":
            result = {
                "ok": False,
                "error": "shared_protection_timeout",
            }
        elif proc.state == "cancelled":
            result = {
                "ok": False,
                "error": "shared_protection_cancelled",
            }
        elif not result:
            result = {
                "ok": False,
                "error": proc.error_code or "shared_protection_command_failed",
            }
        if proc.state != "passed" or proc.returncode != 0:
            result["ok"] = False
            if not isinstance(result.get("error"), str):
                result["error"] = (
                    proc.error_code or "shared_protection_command_failed"
                )
        return result

    def _ebpf_command(
        self,
        action: str,
        *,
        input_digest: Optional[str] = None,
        artifact_sha256: Optional[str] = None,
        transaction: Optional[str] = None,
        netns_inum: Optional[int] = None,
        container_id: Optional[str] = None,
        maintenance: bool = False,
        preserve_record: bool = False,
    ) -> list[str]:
        base = self.runtime.ebpf_action_command(action)
        command = list(base[:-1])
        if input_digest is not None:
            command.extend(("--input-digest", input_digest))
        if artifact_sha256 is not None:
            command.extend(("--artifact-sha256", artifact_sha256))
        if transaction is not None:
            command.extend(("--transaction", transaction))
        if netns_inum is not None:
            command.extend(("--netns-inum", str(netns_inum)))
        if container_id is not None:
            command.extend(("--container-id", container_id))
        if maintenance:
            command.append("--maintenance")
        if preserve_record:
            command.append("--preserve-record")
        command.append(action)
        return command

    def _native_kmod_status(self, *, legacy: bool = False) -> dict[str, Any]:
        script = r'''
set -eu
if [ ! -d /sys/module/xenoid_kmod ]; then printf '{"ok":false,"loaded":false,"digest":null,"artifactSha256":null,"buildId":null,"hasActiveProbes":false,"hasStatfsAbi":false,"statfsSymbol":null,"statfsAbi":null,"probes":[]}\n'; exit 0; fi
digest=$(cat /sys/module/xenoid_kmod/parameters/deployment_digest 2>/dev/null || true)
artifact=$(cat /sys/module/xenoid_kmod/parameters/artifact_digest 2>/dev/null || true)
build_id=$(od -An -tx1 /sys/module/xenoid_kmod/notes/.note.gnu.build-id 2>/dev/null | tr -d ' \n' | tail -c 40)
case "$digest:$artifact:$build_id" in *[!0-9a-f:]* ) digest=invalid; artifact=invalid; build_id=invalid;; esac
if [ "${#digest}" -ne 64 ] || [ "${#artifact}" -ne 64 ] || [ "${#build_id}" -ne 40 ]; then digest=invalid; artifact=invalid; build_id=invalid; fi
if [ "$digest" = invalid ]; then printf '{"ok":false,"loaded":true,"digest":null,"artifactSha256":null,"buildId":null,"hasActiveProbes":false,"hasStatfsAbi":false,"statfsSymbol":null,"statfsAbi":null,"probes":[]}\n'; exit 0; fi
test -r /sys/fs/selinux/enforce
test -r /sys/fs/selinux/policyvers
has_active_probes=false
if [ -e /sys/module/xenoid_kmod/parameters/active_probes ]; then has_active_probes=true; fi
has_statfs_abi=false
if [ -e /sys/module/xenoid_kmod/parameters/statfs_abi ]; then has_statfs_abi=true; fi
statfs_sym=$(cat /sys/module/xenoid_kmod/parameters/statfs_symbol 2>/dev/null || true)
statfs_abi=$(cat /sys/module/xenoid_kmod/parameters/statfs_abi 2>/dev/null || true)
case "$statfs_sym" in *[!A-Za-z0-9_.-]*) statfs_sym=invalid;; esac
case "$statfs_abi" in *[!A-Za-z0-9_.-]*) statfs_abi=invalid;; esac
probe_csv=$(cat /sys/module/xenoid_kmod/parameters/active_probes 2>/dev/null || true)
probe_json=$(printf '%s\n' "$probe_csv" | awk 'BEGIN{out="["; n=0} {for(i=1;i<=NF;i++){if(n++)out=out ","; out=out "\"" $i "\""}} END{print out "]"}')
printf '{"ok":true,"loaded":true,"digest":"%s","artifactSha256":"%s","buildId":"%s","hasActiveProbes":%s,"hasStatfsAbi":%s,"statfsSymbol":"%s","statfsAbi":"%s","probes":%s}\n' "$digest" "$artifact" "$build_id" "$has_active_probes" "$has_statfs_abi" "$statfs_sym" "$statfs_abi" "$probe_json"
'''
        proc = self.runtime._engine_host_shell(script, timeout=30)
        data = self._last_json(proc.stdout or "")
        if proc.returncode != 0 or not data:
            return {
                "ok": False,
                "loaded": False,
                "digest": None,
                "hasActiveProbes": False,
                "hasStatfsAbi": False,
                "statfsSymbol": None,
                "statfsAbi": None,
                "probes": [],
                "error": "shared_protection_kmod_status_failed",
            }
        digest = data.get("digest")
        artifact_sha = data.get("artifactSha256")
        build_id = data.get("buildId")
        probes = data.get("probes")
        has_active_probes = data.get("hasActiveProbes") is True
        has_statfs_abi = data.get("hasStatfsAbi") is True
        raw_sym = data.get("statfsSymbol")
        raw_abi = data.get("statfsAbi")
        statfs_symbol = raw_sym if isinstance(raw_sym, str) and raw_sym else None
        statfs_abi = raw_abi if isinstance(raw_abi, str) and raw_abi else None
        valid_v2_statfs = (
            statfs_symbol is not None
            and (
                (
                    (statfs_symbol == "vfs_statfs" or statfs_symbol.startswith("vfs_statfs."))
                    and statfs_abi in _VALID_V2_STATFS_ABIS
                )
                or (
                    statfs_symbol == "statfs_by_dentry"
                    and statfs_abi == "dentry_wrapper_int"
                )
            )
        )
        base_ok = (
            data.get("ok") is True
            and _SHA256.fullmatch(digest or "") is not None
            and _SHA256.fullmatch(artifact_sha or "") is not None
            and _BUILD_ID.fullmatch(build_id or "") is not None
        )
        legacy_ok = (
            base_ok
            and not has_active_probes
            and not has_statfs_abi
            and probes == []
        )
        ok = legacy_ok if legacy else (base_ok and probes == list(KMOD_PROBES) and valid_v2_statfs)
        return {
            "ok": ok,
            "legacyOk": legacy_ok,
            "loaded": data.get("loaded") is True,
            "digest": digest if _SHA256.fullmatch(digest or "") else None,
            "artifactSha256": (
                artifact_sha
                if _SHA256.fullmatch(artifact_sha or "")
                else None
            ),
            "buildId": (
                build_id if _BUILD_ID.fullmatch(build_id or "") else None
            ),
            "hasActiveProbes": has_active_probes,
            "hasStatfsAbi": has_statfs_abi,
            "statfsSymbol": statfs_symbol,
            "statfsAbi": statfs_abi,
            "modules": list(KMOD_MODULES) if data.get("loaded") is True else [],
            "probes": list(KMOD_PROBES) if (base_ok and probes == list(KMOD_PROBES)) else [],
            **({} if ok else {"error": "shared_protection_kmod_not_ready"}),
        }

    def _native_ebpf_status(self, *, legacy: bool = False) -> dict[str, Any]:
        result = self._run_script(self._ebpf_command("status"), timeout=60)
        schema = result.get("schema")
        digest = result.get("digest")
        artifact_sha = result.get("artifactSha256")
        links = result.get("links")
        maps = result.get("maps")
        probes = result.get("probes")
        attach = result.get("attach")
        legacy_schema = schema == LEGACY_V1_EBPF_SCHEMA
        required_links = LEGACY_V1_INVENTORY["links"] if legacy_schema else list(EBPF_LINKS)
        required_maps = LEGACY_V1_INVENTORY["maps"] if legacy_schema else list(EBPF_MAPS)
        required_probes = list(_LEGACY_EBPF_PROBES if legacy_schema else EBPF_PROBES)
        valid_tags = _decode_program_tags(result.get("programTags"), legacy=legacy_schema)
        valid_digest = isinstance(digest, str) and _SHA256.fullmatch(digest) is not None
        valid_artifact = isinstance(artifact_sha, str) and _SHA256.fullmatch(artifact_sha) is not None
        valid_attach = attach in (_LEGACY_ATTACH_MODES if legacy_schema else ("lsm",))
        common_ok = (
            result.get("ok") is True
            and result.get("loaded") is True
            and valid_digest
            and valid_artifact
            and valid_tags is not None
            and links == required_links
            and maps == required_maps
            and probes == required_probes
            and valid_attach
        )
        ok = common_ok and schema == (LEGACY_V1_EBPF_SCHEMA if legacy else EBPF_SCHEMA)
        legacy_ok = common_ok and legacy_schema
        return {
            "ok": ok,
            "legacyOk": legacy_ok,
            "schema": schema if isinstance(schema, str) else None,
            "loaded": result.get("loaded") is True,
            "pinsAbsent": schema == EBPF_SCHEMA and result.get("loaded") is False and result.get("pinsAbsent") is True,
            "digest": digest if valid_digest else None,
            "artifactSha256": artifact_sha if valid_artifact else None,
            "programTags": valid_tags,
            "attach": attach if valid_attach else None,
            "scopeCount": int(result.get("scopeCount") or 0) if isinstance(result.get("scopeCount"), int) else 0,
            "links": links if links == required_links else [],
            "maps": maps if maps == required_maps else [],
            "probes": probes if probes == required_probes else [],
            **({} if ok else {"error": str(result.get("error") or "shared_protection_ebpf_not_ready")}),
        }

    def _read_record(self) -> Optional[dict[str, Any]]:
        script = rf'''
set -eu
p={STATE_PATH!r}
d={STATE_DIRECTORY!r}
parent={STATE_PARENT!r}
if [ -e "$parent" ]; then
    [ -d "$parent" ] && [ ! -L "$parent" ]
    [ "$(stat -c '%u:%g:%a' "$parent")" = '0:0:755' ]
fi
if [ -e "$d" ]; then
    [ -d "$d" ] && [ ! -L "$d" ]
    [ "$(stat -c '%u:%g:%a' "$d")" = '0:0:700' ]
fi
current="$d/current"
loader="$current/xenoid-ebpf-loader"
if [ -e "$current" ]; then
    [ -d "$current" ] && [ ! -L "$current" ]
    [ "$(stat -c '%u:%g:%a' "$current")" = '0:0:700' ]
fi
if [ -e "$loader" ]; then
    [ -f "$loader" ] && [ ! -L "$loader" ]
    [ "$(stat -c '%u:%g:%a:%h' "$loader")" = '0:0:700:1' ]
fi
if [ ! -e "$p" ]; then printf 'ABSENT\n'; exit 0; fi
[ -f "$p" ] && [ ! -L "$p" ]
[ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ]
printf 'PRESENT\n'
base64 < "$p"
'''
        proc = self.runtime._engine_host_shell(script, timeout=30)
        lines = (proc.stdout or "").splitlines()
        if proc.returncode != 0 or not lines:
            raise SharedProtectionError("shared_protection_state_invalid")
        if lines[0] == "ABSENT":
            return None
        if lines[0] != "PRESENT":
            raise SharedProtectionError("shared_protection_state_invalid")
        try:
            raw = base64.b64decode("".join(lines[1:]), validate=True)
            if len(raw) > 65536 or not raw.endswith(b"\n"):
                raise ValueError
            value = json.loads(raw)
        except (ValueError, json.JSONDecodeError) as exc:
            raise SharedProtectionError("shared_protection_state_invalid") from exc
        self._validate_record(value)
        canonical = self._canonical(value) + b"\n"
        if raw != canonical:
            raise SharedProtectionError("shared_protection_state_invalid")
        return value

    def _read_legacy_v1_record(self) -> Optional[dict[str, Any]]:
        script = rf'''
set -eu
p={LEGACY_V1_STATE_PATH!r}
if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf 'ABSENT\n'; exit 0; fi
[ -f "$p" ] && [ ! -L "$p" ]
[ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ]
printf 'PRESENT\n'
base64 < "$p"
'''
        proc = self.runtime._engine_host_shell(script, timeout=30)
        lines = (proc.stdout or "").splitlines()
        if proc.returncode != 0 or not lines:
            raise SharedProtectionError("shared_protection_state_invalid")
        if lines[0] == "ABSENT":
            return None
        if lines[0] != "PRESENT":
            raise SharedProtectionError("shared_protection_state_invalid")
        try:
            raw = base64.b64decode("".join(lines[1:]), validate=True)
            if len(raw) > 65536 or not raw.endswith(b"\n"):
                raise ValueError
            value = json.loads(raw)
            if raw != self._canonical(value) + b"\n":
                raise ValueError
            tags = self._validate_record(value, legacy=True)
        except (ValueError, json.JSONDecodeError, SharedProtectionError) as exc:
            raise SharedProtectionError("shared_protection_state_invalid") from exc
        value["ebpf"]["programTags"] = tags
        return value

    @classmethod
    def _validate_record(cls, value: Any, *, legacy: bool = False) -> dict[str, str]:
        schema = LEGACY_V1_SCHEMA if legacy else SCHEMA
        top = {
            "schema",
            "engineId",
            "kernelDigest",
            "expectedDigest",
            "currentDigest",
            "lastKnownGoodDigest",
            "inventory",
            "kmod",
            "ebpf",
        }
        if not isinstance(value, dict) or set(value) != top or value.get("schema") != schema:
            raise SharedProtectionError("shared_protection_state_invalid")
        for key in (
            "engineId",
            "kernelDigest",
            "expectedDigest",
            "currentDigest",
            "lastKnownGoodDigest",
        ):
            if not isinstance(value[key], str) or _SHA256.fullmatch(value[key]) is None:
                raise SharedProtectionError("shared_protection_state_invalid")
        inventory = value.get("inventory")
        if (
            not isinstance(inventory, dict)
            or set(inventory) != {"modules", "links", "maps", "probes"}
            or any(
                not isinstance(inventory.get(k), list)
                or not inventory[k]
                or any(not isinstance(item, str) or not item for item in inventory[k])
                for k in ("modules", "links", "maps", "probes")
            )
            or (legacy and inventory != LEGACY_V1_INVENTORY)
        ):
            raise SharedProtectionError("shared_protection_state_invalid")
        kmod = value.get("kmod")
        ebpf = value.get("ebpf")
        if (
            not isinstance(kmod, dict)
            or set(kmod) != {"inputDigest", "artifactSha256", "buildId"}
            or _BUILD_ID.fullmatch(str(kmod.get("buildId") or "")) is None
        ):
            raise SharedProtectionError("shared_protection_state_invalid")
        if (
            not isinstance(ebpf, dict)
            or set(ebpf)
            != {"inputDigest", "artifactSha256", "attachMode", "programTags"}
        ):
            raise SharedProtectionError("shared_protection_state_invalid")
        tags = _decode_program_tags(ebpf["programTags"], legacy=legacy)
        if tags is None or ebpf["attachMode"] not in (_LEGACY_ATTACH_MODES if legacy else ("lsm",)):
            raise SharedProtectionError("shared_protection_state_invalid")
        for component in (kmod, ebpf):
            for key in ("inputDigest", "artifactSha256"):
                if not isinstance(component[key], str) or _SHA256.fullmatch(component[key]) is None:
                    raise SharedProtectionError("shared_protection_state_invalid")
        recomputed = cls._deployment_digest(
            str(value["engineId"]),
            str(value["kernelDigest"]),
            str(kmod["inputDigest"]),
            str(ebpf["inputDigest"]),
            inventory=inventory,
            schema=schema,
        )
        if (
            value["expectedDigest"] != recomputed
            or value["currentDigest"] != recomputed
            or value["lastKnownGoodDigest"] != recomputed
        ):
            raise SharedProtectionError("shared_protection_state_invalid")
        return tags

    def _validate_artifact_parent(self, component: str, input_digest: str) -> None:
        if (
            component not in {"kmod", "ebpf"}
            or _SHA256.fullmatch(input_digest) is None
        ):
            raise SharedProtectionError("shared_protection_artifact_invalid")
        directories = (
            STATE_DIRECTORY,
            f"{STATE_DIRECTORY}/artifacts",
            f"{STATE_DIRECTORY}/artifacts/{component}",
            f"{STATE_DIRECTORY}/artifacts/{component}/{input_digest}",
        )
        script = (
            "set -eu; parent="
            + repr(STATE_PARENT)
            + "; if [ -e \"$parent\" ]; then [ -d \"$parent\" ] && [ ! -L \"$parent\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$parent\")\" = '0:0:755' ]; fi; "
            + "for d in "
            + " ".join(repr(value) for value in directories)
            + "; do if [ -e \"$d\" ]; then [ -d \"$d\" ] && [ ! -L \"$d\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$d\")\" = '0:0:700' ]; fi; done"
        )
        proc = self.runtime._engine_host_shell(script, timeout=30)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_artifact_invalid")

    def _artifact_valid(
        self,
        component: str,
        input_digest: str,
        expected_sha: str,
    ) -> bool:
        if (
            component not in {"kmod", "ebpf"}
            or _SHA256.fullmatch(input_digest) is None
            or _SHA256.fullmatch(expected_sha) is None
        ):
            return False
        name = "xenoid_kmod.ko" if component == "kmod" else "xenoid-ebpf-loader"
        directory = f"{STATE_DIRECTORY}/artifacts/{component}/{input_digest}"
        path = f"{directory}/{name}"
        mode = "600" if component == "kmod" else "700"
        script = (
            "set -eu; parent="
            + repr(STATE_PARENT)
            + "; [ -d \"$parent\" ] && [ ! -L \"$parent\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$parent\")\" = '0:0:755' ]; "
            + "for d in "
            + " ".join(
                repr(value)
                for value in (
                    STATE_DIRECTORY,
                    f"{STATE_DIRECTORY}/artifacts",
                    f"{STATE_DIRECTORY}/artifacts/{component}",
                    directory,
                )
            )
            + "; do [ -d \"$d\" ] && [ ! -L \"$d\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$d\")\" = '0:0:700' ]; done; p="
            + repr(path)
            + "; [ -f \"$p\" ] && [ ! -L \"$p\" ]; "
            + f"[ \"$(stat -c '%u:%g:%a:%h' \"$p\")\" = '0:0:{mode}:1' ]; "
            + "sha256sum \"$p\" | cut -d ' ' -f 1"
        )
        proc = self.runtime._engine_host_shell(script, timeout=30)
        return (
            proc.returncode == 0
            and (proc.stdout or "").strip() == expected_sha
        )

    def _current_loader_valid(self, expected_sha: str) -> bool:
        if _SHA256.fullmatch(expected_sha) is None:
            return False
        script = (
            "set -eu; p=/var/lib/xenoid/shared-protection/current/"
            "xenoid-ebpf-loader; [ -f \"$p\" ] && [ ! -L \"$p\" ]; "
            "[ \"$(stat -c '%u:%g:%a:%h' \"$p\")\" = '0:0:700:1' ]; "
            "sha256sum \"$p\" | cut -d ' ' -f 1"
        )
        result = self.runtime._engine_host_shell(script, timeout=30)
        return (
            result.returncode == 0
            and (result.stdout or "").strip() == expected_sha
        )

    def _record_valid_for(
        self,
        record: Optional[Mapping[str, Any]],
        inputs: ProtectionInputs,
        current_digest: Optional[str],
        attach_mode: Optional[str],
        kmod_artifact_sha256: Optional[str],
        ebpf_artifact_sha256: Optional[str],
        kmod_build_id: Optional[str],
        ebpf_program_tags: Optional[Mapping[str, str]],
    ) -> bool:
        if record is None or current_digest is None:
            return False
        if any(
            (
                record.get("inventory")
                != {
                    "modules": list(KMOD_MODULES),
                    "links": list(EBPF_LINKS),
                    "maps": list(EBPF_MAPS),
                    "probes": [*KMOD_PROBES, *EBPF_PROBES],
                },
                record.get("engineId") != inputs.engine_id,
                record.get("kernelDigest") != inputs.kernel_digest,
                record.get("expectedDigest") != inputs.expected_digest,
                record.get("currentDigest") != current_digest,
                record.get("lastKnownGoodDigest") != current_digest,
                record.get("kmod", {}).get("inputDigest")
                != inputs.kmod_input_digest,
                record.get("ebpf", {}).get("inputDigest")
                != inputs.ebpf_input_digest,
                record.get("ebpf", {}).get("attachMode") != attach_mode,
                record.get("kmod", {}).get("artifactSha256")
                != kmod_artifact_sha256,
                record.get("ebpf", {}).get("artifactSha256")
                != ebpf_artifact_sha256,
                record.get("kmod", {}).get("buildId") != kmod_build_id,
                record.get("ebpf", {}).get("programTags")
                != ebpf_program_tags,
            )
        ):
            return False
        kmod_sha = str(record["kmod"]["artifactSha256"])
        ebpf_sha = str(record["ebpf"]["artifactSha256"])
        if (
            type(self)._artifact_valid is SharedProtectionManager._artifact_valid
            and type(self)._current_loader_valid is SharedProtectionManager._current_loader_valid
            and "_artifact_valid" not in self.__dict__
            and "_current_loader_valid" not in self.__dict__
            and self._is_real_engine_shell()
        ):
            return self._record_artifacts_valid_batched(
                inputs.kmod_input_digest,
                kmod_sha,
                inputs.ebpf_input_digest,
                ebpf_sha,
            )
        return (
            self._artifact_valid("kmod", inputs.kmod_input_digest, kmod_sha)
            and self._artifact_valid("ebpf", inputs.ebpf_input_digest, ebpf_sha)
            and self._current_loader_valid(ebpf_sha)
        )

    def _is_real_engine_shell(self) -> bool:
        shell = getattr(self.runtime, "_engine_host_shell", None)
        return (
            callable(shell)
            and "_engine_host_shell" not in getattr(self.runtime, "__dict__", {})
            and getattr(shell, "__name__", "") == "_engine_host_shell"
        )

    def _record_artifacts_valid_batched(
        self,
        kmod_input_digest: str,
        kmod_sha: str,
        ebpf_input_digest: str,
        ebpf_sha: str,
    ) -> bool:
        if any(
            _SHA256.fullmatch(v) is None
            for v in (kmod_input_digest, kmod_sha, ebpf_input_digest, ebpf_sha)
        ):
            return False
        kmod_dir = f"{STATE_DIRECTORY}/artifacts/kmod/{kmod_input_digest}"
        ebpf_dir = f"{STATE_DIRECTORY}/artifacts/ebpf/{ebpf_input_digest}"
        kmod_path = f"{kmod_dir}/xenoid_kmod.ko"
        ebpf_path = f"{ebpf_dir}/xenoid-ebpf-loader"
        cur_loader = f"{STATE_DIRECTORY}/current/xenoid-ebpf-loader"
        dirs = (
            STATE_DIRECTORY,
            f"{STATE_DIRECTORY}/artifacts",
            f"{STATE_DIRECTORY}/artifacts/kmod",
            kmod_dir,
            f"{STATE_DIRECTORY}/artifacts/ebpf",
            ebpf_dir,
        )
        script = (
            "set -eu; parent="
            + repr(STATE_PARENT)
            + "; [ -d \"$parent\" ] && [ ! -L \"$parent\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$parent\")\" = '0:0:755' ]; "
            + "for d in "
            + " ".join(repr(value) for value in dirs)
            + "; do [ -d \"$d\" ] && [ ! -L \"$d\" ]; "
            + "[ \"$(stat -c '%u:%g:%a' \"$d\")\" = '0:0:700' ]; done; "
            + f"kp={kmod_path!r}; [ -f \"$kp\" ] && [ ! -L \"$kp\" ]; "
            + "[ \"$(stat -c '%u:%g:%a:%h' \"$kp\")\" = '0:0:600:1' ]; "
            + f"ep={ebpf_path!r}; [ -f \"$ep\" ] && [ ! -L \"$ep\" ]; "
            + "[ \"$(stat -c '%u:%g:%a:%h' \"$ep\")\" = '0:0:700:1' ]; "
            + f"cp={cur_loader!r}; [ -f \"$cp\" ] && [ ! -L \"$cp\" ]; "
            + "[ \"$(stat -c '%u:%g:%a:%h' \"$cp\")\" = '0:0:700:1' ]; "
            + "printf '%s\\n%s\\n%s\\n' "
            + "\"$(sha256sum \"$kp\" | cut -d ' ' -f 1)\" "
            + "\"$(sha256sum \"$ep\" | cut -d ' ' -f 1)\" "
            + "\"$(sha256sum \"$cp\" | cut -d ' ' -f 1)\""
        )
        proc = self.runtime._engine_host_shell(script, timeout=30)
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        return (
            proc.returncode == 0
            and len(lines) == 3
            and lines[0] == kmod_sha
            and lines[1] == ebpf_sha
            and lines[2] == ebpf_sha
        )

    def _runtime_inventory(self) -> RuntimeInventory:
        docker = self.runtime.docker_base_cmd()
        env = self.runtime.docker_env()
        list_command = [*docker, "ps", "-aq", "--no-trunc", "--filter", "label=dev.xenoid.owner=xenoid"]
        proc = run(list_command, timeout=30, env=env)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_ownership_ambiguous")
        ids = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if any(_SHA256.fullmatch(value) is None for value in ids):
            raise SharedProtectionError("shared_protection_ownership_ambiguous")
        if not ids:
            return RuntimeInventory(0, False, self._digest([]), 0)
        # A full inspect includes argv, environment, and unrelated engine state.
        # Read only inventory fields, in bounded groups; never accept a partial
        # result when a container disappears or command output is truncated.
        projection = (
            '{"Id":{{json .Id}},"Image":{{json .Image}},"Running":{{json .State.Running}},'
            '"Labels":{{json .Config.Labels}},"Mounts":{{json .Mounts}},'
            '"Networks":{{json .NetworkSettings.Networks}}}'
        )

        def inspect_rows() -> Iterator[dict[str, Any]]:
            for start in range(0, len(ids), 8):
                batch = ids[start:start + 8]
                result = run([*docker, "inspect", "--type", "container", "--format", projection, *batch],
                             timeout=30, env=env)
                lines = (result.stdout or "").splitlines()
                if result.returncode != 0 or len(lines) != len(batch):
                    raise SharedProtectionError("shared_protection_ownership_ambiguous")
                for expected, line in zip(batch, lines):
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise SharedProtectionError("shared_protection_ownership_ambiguous") from exc
                    if not isinstance(row, dict) or row.get("Id") != expected:
                        raise SharedProtectionError("shared_protection_ownership_ambiguous")
                    yield row

        seen_instances: set[str] = set()
        seen_tags: set[str] = set()
        active = 0
        sibling_active = False
        inventory_rows: list[dict[str, Any]] = []
        for row in inspect_rows():
            labels = row.get("Labels")
            running = row.get("Running")
            if not isinstance(labels, dict) or not isinstance(running, bool):
                raise SharedProtectionError("shared_protection_ownership_ambiguous")
            instance_id = labels.get("dev.xenoid.instance_id")
            resource_tag = labels.get("dev.xenoid.resource_tag")
            if (
                labels.get("dev.xenoid.owner") != "xenoid"
                or labels.get("dev.xenoid.schema") != "1"
                or _INSTANCE_ID.fullmatch(instance_id or "") is None
                or _RESOURCE_TAG.fullmatch(resource_tag or "") is None
                or not isinstance(labels.get("dev.xenoid.instance_name"), str)
                or not labels["dev.xenoid.instance_name"]
                or instance_id in seen_instances
                or resource_tag in seen_tags
            ):
                raise SharedProtectionError("shared_protection_ownership_ambiguous")
            seen_instances.add(instance_id)
            seen_tags.add(resource_tag)
            networks = row.get("Networks")
            mounts = row.get("Mounts")
            inventory_rows.append({
                "instanceId": instance_id,
                "instanceName": labels["dev.xenoid.instance_name"],
                "resourceTag": resource_tag,
                "containerId": row.get("Id"),
                "imageId": row.get("Image"),
                "runtimeEpoch": labels.get("dev.xenoid.runtime_epoch"),
                "running": running,
                "volumes": sorted(
                    str(item.get("Name"))
                    for item in mounts
                    if isinstance(item, Mapping) and item.get("Type") == "volume"
                ) if isinstance(mounts, list) else [],
                "networks": sorted(
                    (
                        {
                            "name": str(name),
                            "id": str(value.get("NetworkID") or ""),
                            "ip": str(value.get("IPAddress") or ""),
                        }
                        for name, value in networks.items()
                        if isinstance(value, Mapping)
                    ),
                    key=lambda item: item["name"],
                ) if isinstance(networks, Mapping) else [],
            })
            if running:
                active += 1
                if instance_id != self.runtime.context.instance_id:
                    sibling_active = True
        inventory_rows.sort(key=lambda value: (value["instanceId"], value["containerId"] or ""))
        inventory_digest = hashlib.sha256(
            json.dumps(inventory_rows, sort_keys=True, separators=(",", ":")).encode("ascii")
        ).hexdigest()
        return RuntimeInventory(
            active,
            sibling_active,
            inventory_digest,
            len(inventory_rows),
        )
    @staticmethod
    def _validate_transition_state(
        previous: Optional[Mapping[str, Any]],
        inputs: ProtectionInputs,
        kmod: Mapping[str, Any],
        ebpf: Mapping[str, Any],
    ) -> None:
        previous_kmod = (
            previous.get("kmod", {}).get("inputDigest")
            if isinstance(previous, Mapping)
            and isinstance(previous.get("kmod"), Mapping)
            else None
        )
        previous_ebpf = (
            previous.get("ebpf", {}).get("inputDigest")
            if isinstance(previous, Mapping)
            and isinstance(previous.get("ebpf"), Mapping)
            else None
        )
        for observed, desired, before in (
            (kmod, inputs.kmod_input_digest, previous_kmod),
            (ebpf, inputs.ebpf_input_digest, previous_ebpf),
        ):
            digest = observed.get("digest")
            loaded = observed.get("loaded") is True
            allowed = {desired}
            if isinstance(before, str):
                allowed.add(before)
            if loaded and (
                not isinstance(digest, str)
                or digest not in allowed
            ):
                raise SharedProtectionError(
                    "shared_protection_state_conflict"
                )


    def _unload_unbound_legacy_kmod(self) -> dict[str, Any]:
        result = self._run_script(
            [
                *self.runtime.build_kmod_command(),
                "--unload",
                "--maintenance",
            ],
            timeout=120,
        )
        if result.get("ok") is not True:
            raise SharedProtectionError(
                str(
                    result.get("error")
                    or "shared_protection_legacy_unload_failed"
                )
            )
        observed = self._native_kmod_status()
        if observed.get("loaded") is True:
            raise SharedProtectionError(
                "shared_protection_unload_unverified"
            )
        return observed

    def _observe(self, inputs: ProtectionInputs) -> tuple[dict[str, Any], dict[str, Any], Optional[str]]:
        if self._is_real_engine_shell():
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                f_userns = pool.submit(
                    self.runtime._engine_host_shell,
                    "docker info --format '{{json .SecurityOptions}}'",
                    timeout=20,
                )
                f_kmod = pool.submit(self._native_kmod_status)
                f_ebpf = pool.submit(self._native_ebpf_status)
                userns = f_userns.result()
                if userns.returncode != 0 or "userns" in (userns.stdout or "").lower():
                    failure = {
                        "ok": False,
                        "loaded": False,
                        "digest": None,
                        "error": "shared_protection_userns_remap_unsupported",
                    }
                    return dict(failure), dict(failure), None
                kmod = f_kmod.result()
                ebpf = f_ebpf.result()
        else:
            userns = self.runtime._engine_host_shell(
                "docker info --format '{{json .SecurityOptions}}'", timeout=20
            )
            if userns.returncode != 0 or "userns" in (userns.stdout or "").lower():
                failure = {
                    "ok": False,
                    "loaded": False,
                    "digest": None,
                    "error": "shared_protection_userns_remap_unsupported",
                }
                return dict(failure), dict(failure), None
            kmod = self._native_kmod_status()
            ebpf = self._native_ebpf_status()
        current: Optional[str] = None
        if kmod.get("ok") is True and ebpf.get("ok") is True:
            current = self._deployment_digest(
                inputs.engine_id,
                inputs.kernel_digest,
                str(kmod["digest"]),
                str(ebpf["digest"]),
            )
        return kmod, ebpf, current

    def _status_locked(self) -> dict[str, Any]:
        inputs = None
        try:
            if self._is_real_engine_shell():
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    f_inputs = pool.submit(self.inputs)
                    f_inventory = pool.submit(self._runtime_inventory)
                    f_record = pool.submit(self._read_record)
                    inputs = f_inputs.result()
                    inventory = f_inventory.result()
                    record = f_record.result()
            else:
                inputs = self.inputs()
                inventory = self._runtime_inventory()
                record = self._read_record()
            kmod, ebpf, current = self._observe(inputs)
            state_valid = self._record_valid_for(
                record,
                inputs,
                current,
                ebpf.get("attach"),
                kmod.get("artifactSha256"),
                ebpf.get("artifactSha256"),
                kmod.get("buildId"),
                ebpf.get("programTags"),
            )
            native_matches = current == inputs.expected_digest
            ok = native_matches and state_valid
            kmod_replacement = (
                kmod.get("ok") is not True
                or kmod.get("digest") != inputs.kmod_input_digest
            )
            return {
                "ok": ok,
                "scope": "engine-host",
                "engineId": inputs.engine_id,
                "expectedDigest": inputs.expected_digest,
                "currentDigest": current,
                "reused": ok,
                "replacementRequired": not ok,
                "maintenanceRequired": bool(kmod_replacement),
                "siblingRuntimeActive": inventory.sibling_active,
                "activeRuntimeCount": inventory.active_count,
                "runtimeInventoryDigest": inventory.inventory_digest,
                "runtimeInventoryCount": inventory.inventory_count,
                "kernel": kmod,
                "ebpf": ebpf,
                **(
                    {}
                    if ok
                    else {
                        "error": "shared_protection_reload_requires_maintenance"
                        if kmod_replacement and inventory.active_count
                        else "shared_protection_state_invalid"
                        if native_matches and not state_valid
                        else "shared_protection_drift"
                    }
                ),
            }
        except BaseException as exc:
            return {
                "ok": False,
                "scope": "engine-host",
                "engineId": inputs.engine_id if inputs is not None else None,
                "expectedDigest": inputs.expected_digest if inputs is not None else None,
                "currentDigest": None,
                "reused": False,
                "replacementRequired": True,
                "maintenanceRequired": inputs is not None,
                "siblingRuntimeActive": False,
                "activeRuntimeCount": 0,
                "runtimeInventoryDigest": None,
                "runtimeInventoryCount": 0,
                "kernel": {"ok": False, "loaded": False},
                "ebpf": {"ok": False, "loaded": False},
                "error": self._safe_error(exc, "shared_protection_status_failed"),
            }
    def status(self) -> dict[str, Any]:
        if self.runtime._shared_protection_capability is not None:
            return self._status_locked()
        try:
            with self.runtime._shared_protection_engine_lock():
                return self._status_locked()
        except BaseException as exc:
            return {
                "ok": False,
                "scope": "engine-host",
                "engineId": None,
                "expectedDigest": None,
                "currentDigest": None,
                "reused": False,
                "replacementRequired": True,
                "maintenanceRequired": False,
                "siblingRuntimeActive": False,
                "activeRuntimeCount": 0,
                "runtimeInventoryDigest": None,
                "runtimeInventoryCount": 0,
                "kernel": {"ok": False, "loaded": False},
                "ebpf": {"ok": False, "loaded": False},
                "error": self._safe_error(
                    exc,
                    "shared_protection_status_failed",
                ),
            }

    def smoke(self) -> dict[str, Any]:
        status: dict[str, Any] = {}
        try:
            with self.runtime._shared_protection_engine_lock():
                status = self.status()
                if status.get("ok") is not True:
                    return status
                host_proof = r'''
set -eu
p=$(mktemp /var/tmp/.xenoid-shared-protection-proof.XXXXXXXX)
ns=xenoid-unregistered-$$
trap 'ip netns del "$ns" >/dev/null 2>&1 || true; rm -f -- "$p"' EXIT HUP INT TERM
[ -f "$p" ] && [ ! -L "$p" ]
[ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
printf x >"$p"; chmod 0644 "$p"
cat "$p" >/dev/null
setpriv --reuid=10000 --regid=10000 --clear-groups cat "$p" >/dev/null
ip netns add "$ns"
ip -n "$ns" link add rmnet_data0 type veth peer name veth1
ip netns exec "$ns" setpriv --reuid=10000 --regid=10000 --clear-groups cat "$p" >/dev/null
'''
                host = self.runtime._engine_host_shell(host_proof, timeout=45)
                if host.returncode != 0:
                    raise SharedProtectionError(
                        "shared_protection_host_scope_isolation_failed"
                    )
                container, _ = self.runtime._owned_container_record(timeout=10)
                state = (
                    container.get("State")
                    if isinstance(container, Mapping)
                    else None
                )
                container_id = (
                    container.get("Id")
                    if isinstance(container, Mapping)
                    else None
                )
                if (
                    not isinstance(state, Mapping)
                    or state.get("Running") is not True
                    or not isinstance(container_id, str)
                    or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
                ):
                    raise SharedProtectionError(
                        "shared_protection_runtime_unavailable"
                    )
                privileged_probe = "cat /sys/fs/selinux/enforce >/dev/null && cat /dev/null >/dev/null"
                for uid in ("0", "1000"):
                    seconds = bounded_timeout(30.0) or 30.0
                    result = run_bounded(
                        [
                            *self.runtime.docker_base_cmd(),
                            "exec", "--user", uid, container_id,
                            "sh", "-c", privileged_probe,
                        ],
                        cwd=self.project_root,
                        deadline=time.monotonic() + max(0.001, seconds),
                        env=self.runtime.docker_env(),
                        project_root=self.project_root,
                    )
                    if result.state != "passed" or result.returncode != 0:
                        raise SharedProtectionError("shared_protection_privileged_allow_proof_failed")
                probe = (
                    "out=$(cat /sys/fs/selinux/enforce 2>&1) && exit 1; "
                    "printf '%s' \"$out\" | grep -q 'Permission denied' || exit 1; "
                    "out=$(ls -d /mnt/vendor/persist_staging 2>&1) && exit 1; "
                    "printf '%s' \"$out\" | grep -q 'No such file or directory' || exit 1; "
                    "cat /dev/null >/dev/null"
                )
                for uid in ("10000", "99000", "1010000"):
                    seconds = bounded_timeout(30.0) or 30.0
                    result = run_bounded(
                        [
                            *self.runtime.docker_base_cmd(),
                            "exec",
                            "--user",
                            uid,
                            container_id,
                            "sh",
                            "-c",
                            probe,
                        ],
                        cwd=self.project_root,
                        deadline=time.monotonic() + max(0.001, seconds),
                        env=self.runtime.docker_env(),
                        project_root=self.project_root,
                    )
                    if result.state != "passed" or result.returncode != 0:
                        raise SharedProtectionError(
                            "shared_protection_android_deny_proof_failed"
                        )
                final = self.status()
                if (
                    final.get("ok") is not True
                    or final.get("engineId") != status.get("engineId")
                    or final.get("currentDigest")
                    != status.get("currentDigest")
                ):
                    raise SharedProtectionError(
                        "shared_protection_state_conflict"
                    )
                return {
                    "ok": True,
                    "schema": "dev.xenoid.protection-smoke/v2",
                    "scope": "engine-host",
                    "engineId": final.get("engineId"),
                    "expectedDigest": final.get("expectedDigest"),
                    "currentDigest": final.get("currentDigest"),
                    "probes": [
                        "hostUnregisteredScopeAllow",
                        "hostUnregisteredRmnetAllow",
                        "hostPrivilegedAllow",
                        "androidRootAllow",
                        "androidSystemAllow",
                        "androidAppDeny",
                        "androidIsolatedDeny",
                        "androidSecondUserDeny",
                    ],
                }
        except BaseException as exc:
            return {
                "ok": False,
                "schema": "dev.xenoid.protection-smoke/v2",
                "engineId": status.get("engineId"),
                "expectedDigest": status.get("expectedDigest"),
                "currentDigest": status.get("currentDigest"),
                "error": self._safe_error(
                    exc,
                    "shared_protection_smoke_failed",
                ),
            }

    def _build(self, inputs: ProtectionInputs) -> BuildArtifacts:
        self._validate_artifact_parent("kmod", inputs.kmod_input_digest)
        self._validate_artifact_parent("ebpf", inputs.ebpf_input_digest)
        transaction = secrets.token_hex(16)
        kmod = self._run_script(
            [
                *self.runtime.build_kmod_command(),
                "--input-digest",
                inputs.kmod_input_digest,
                "--transaction",
                transaction,
                "--stage-only",
            ]
        )
        if (
            kmod.get("ok") is not True
            or kmod.get("transaction") != transaction
            or _SHA256.fullmatch(str(kmod.get("artifactSha256") or "")) is None
            or _BUILD_ID.fullmatch(str(kmod.get("buildId") or "")) is None
        ):
            raise SharedProtectionError(
                str(kmod.get("error") or "shared_protection_kmod_build_failed")
            )
        ebpf = self._run_script(
            [
                *self.runtime.build_ebpf_command(),
                "--input-digest",
                inputs.ebpf_input_digest,
                "--transaction",
                transaction,
                "--stage-only",
            ]
        )
        if (
            ebpf.get("ok") is not True
            or ebpf.get("transaction") != transaction
            or _SHA256.fullmatch(str(ebpf.get("artifactSha256") or "")) is None
        ):
            raise SharedProtectionError(
                str(ebpf.get("error") or "shared_protection_ebpf_build_failed")
            )
        return BuildArtifacts(
            transaction=transaction,
            kmod_build_id=str(kmod["buildId"]),
            kmod_sha256=str(kmod["artifactSha256"]),
            ebpf_sha256=str(ebpf["artifactSha256"]),
        )

    def _publish_build(
        self,
        inputs: ProtectionInputs,
        artifacts: BuildArtifacts,
    ) -> None:
        for command, input_digest, artifact_sha, build_id in (
            (
                self.runtime.build_kmod_command(),
                inputs.kmod_input_digest,
                artifacts.kmod_sha256,
                artifacts.kmod_build_id,
            ),
            (
                self.runtime.build_ebpf_command(),
                inputs.ebpf_input_digest,
                artifacts.ebpf_sha256,
                None,
            ),
        ):
            result = self._run_script(
                [
                    *command,
                    "--input-digest",
                    input_digest,
                    "--transaction",
                    artifacts.transaction,
                    "--artifact-sha256",
                    artifact_sha,
                    "--publish-staged",
                ]
            )
            if (
                result.get("ok") is not True
                or result.get("artifactSha256") != artifact_sha
                or build_id is not None
                and result.get("buildId") != build_id
            ):
                raise SharedProtectionError(
                    str(
                        result.get("error")
                        or "shared_protection_artifact_publish_failed"
                    )
                )

    def _install_kmod(
        self,
        inputs: ProtectionInputs,
        artifacts: BuildArtifacts,
        previous: Optional[Mapping[str, Any]],
    ) -> dict[str, Any]:
        command = [
            *self.runtime.build_kmod_command(),
            "--input-digest",
            inputs.kmod_input_digest,
            "--artifact-sha256",
            artifacts.kmod_sha256,
            "--install",
        ]
        if previous is not None:
            previous_kmod = previous.get("kmod")
            if isinstance(previous_kmod, Mapping):
                command.extend(
                    (
                        "--rollback-input-digest",
                        str(previous_kmod.get("inputDigest")),
                        "--rollback-artifact-sha256",
                        str(previous_kmod.get("artifactSha256")),
                    )
                )
        return self._run_script(command)

    def _restore_kmod(
        self,
        previous: Optional[Mapping[str, Any]],
        current_inputs: Optional[ProtectionInputs] = None,
        current_artifacts: Optional[BuildArtifacts] = None,
        *,
        fallback_kmod: Optional[Mapping[str, Any]] = None,
    ) -> bool:
        if previous is None or not isinstance(previous.get("kmod"), Mapping):
            result = self._run_script(
                [*self.runtime.build_kmod_command(), "--unload", "--maintenance"]
            )
            if result.get("ok") is not True:
                return False
            return self._native_kmod_status().get("loaded") is False
        previous_kmod = previous["kmod"]
        previous_inputs = str(previous_kmod.get("inputDigest") or "")
        previous_sha = str(previous_kmod.get("artifactSha256") or "")
        previous_build_id = str(previous_kmod.get("buildId") or "")
        if (
            _SHA256.fullmatch(previous_inputs) is None
            or _SHA256.fullmatch(previous_sha) is None
            or _BUILD_ID.fullmatch(previous_build_id) is None
            or not self._artifact_valid("kmod", previous_inputs, previous_sha)
        ):
            return False
        command = [
            *self.runtime.build_kmod_command(),
            "--input-digest",
            previous_inputs,
            "--artifact-sha256",
            previous_sha,
        ]
        rollback_input = (
            current_inputs.kmod_input_digest
            if current_inputs is not None
            else str(fallback_kmod.get("inputDigest") or "")
            if isinstance(fallback_kmod, Mapping)
            else ""
        )
        rollback_sha = (
            current_artifacts.kmod_sha256
            if current_artifacts is not None
            else str(fallback_kmod.get("artifactSha256") or "")
            if isinstance(fallback_kmod, Mapping)
            else ""
        )
        if _SHA256.fullmatch(rollback_input) and _SHA256.fullmatch(rollback_sha):
            command.extend(
                (
                    "--rollback-input-digest",
                    rollback_input,
                    "--rollback-artifact-sha256",
                    rollback_sha,
                )
            )
        command.append("--install")
        result = self._run_script(command)
        if (
            result.get("ok") is not True
            or result.get("deploymentDigest") != previous_inputs
            or result.get("artifactSha256") != previous_sha
            or result.get("buildId") != previous_build_id
        ):
            return False
        legacy = previous.get("schema") == LEGACY_V1_SCHEMA
        observed = self._native_kmod_status(legacy=legacy)
        return self._kmod_status_matches_record(observed, previous_kmod, legacy=legacy)

    def _ebpf_transition(
        self,
        desired_input: str,
        desired_artifact_sha256: str,
        *,
        active_count: int,
        previous: Optional[Mapping[str, Any]],
        inputs: Optional[ProtectionInputs] = None,
        artifacts: Optional[BuildArtifacts] = None,
        defer_accept: bool = False,
    ) -> dict[str, Any]:
        if active_count:
            return {
                "ok": False,
                "error": "shared_protection_reload_requires_maintenance",
            }
        return self._ebpf_nonatomic_transition(
            desired_input,
            desired_artifact_sha256,
            previous,
            inputs=inputs,
            artifacts=artifacts,
            defer_accept=defer_accept,
        )

    @classmethod
    def _validate_transition_record(cls, value: Any) -> dict[str, Any]:
        required = {
            "schema",
            "phase",
            "engineId",
            "kernelDigest",
            "oldSchema",
            "oldDigest",
            "oldArtifactSha256",
            "oldKmod",
            "oldEbpf",
            "newDigest",
            "newArtifactSha256",
            "newKmod",
            "newEbpf",
        }
        optional = {"transaction", "rolledBack", "errorCode", "failedDigest"}
        if (
            not isinstance(value, dict)
            or not required.issubset(value)
            or not set(value).issubset(required | optional)
            or value.get("schema") != TRANSITION_SCHEMA
            or value.get("phase") not in TRANSITION_PHASES
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        if (
            not isinstance(value["engineId"], str)
            or _SHA256.fullmatch(value["engineId"]) is None
            or not isinstance(value["kernelDigest"], str)
            or _SHA256.fullmatch(value["kernelDigest"]) is None
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        new_kmod = value["newKmod"]
        new_ebpf = value["newEbpf"]
        if (
            not isinstance(new_kmod, dict)
            or set(new_kmod) != {"inputDigest", "artifactSha256", "buildId"}
            or not isinstance(new_kmod["inputDigest"], str)
            or _SHA256.fullmatch(new_kmod["inputDigest"]) is None
            or not isinstance(new_kmod["artifactSha256"], str)
            or _SHA256.fullmatch(new_kmod["artifactSha256"]) is None
            or not isinstance(new_kmod["buildId"], str)
            or _BUILD_ID.fullmatch(new_kmod["buildId"]) is None
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        if (
            not isinstance(new_ebpf, dict)
            or set(new_ebpf) != {"inputDigest", "artifactSha256"}
            or not isinstance(new_ebpf["inputDigest"], str)
            or _SHA256.fullmatch(new_ebpf["inputDigest"]) is None
            or not isinstance(new_ebpf["artifactSha256"], str)
            or _SHA256.fullmatch(new_ebpf["artifactSha256"]) is None
            or value["newDigest"] != new_ebpf["inputDigest"]
            or value["newArtifactSha256"] != new_ebpf["artifactSha256"]
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        old_schema = value["oldSchema"]
        old_kmod = value["oldKmod"]
        old_ebpf = value["oldEbpf"]
        if old_schema is None:
            if (
                old_kmod is not None
                or old_ebpf is not None
                or value["oldDigest"] is not None
                or value["oldArtifactSha256"] is not None
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
        elif old_schema in {LEGACY_V1_SCHEMA, SCHEMA}:
            old_is_v1 = old_schema == LEGACY_V1_SCHEMA
            if (
                not isinstance(old_kmod, dict)
                or set(old_kmod) != {"inputDigest", "artifactSha256", "buildId"}
                or not isinstance(old_kmod["inputDigest"], str)
                or _SHA256.fullmatch(old_kmod["inputDigest"]) is None
                or not isinstance(old_kmod["artifactSha256"], str)
                or _SHA256.fullmatch(old_kmod["artifactSha256"]) is None
                or not isinstance(old_kmod["buildId"], str)
                or _BUILD_ID.fullmatch(old_kmod["buildId"]) is None
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
            if (
                not isinstance(old_ebpf, dict)
                or set(old_ebpf) != {"inputDigest", "artifactSha256", "attachMode", "programTags"}
                or not isinstance(old_ebpf["inputDigest"], str)
                or _SHA256.fullmatch(old_ebpf["inputDigest"]) is None
                or not isinstance(old_ebpf["artifactSha256"], str)
                or _SHA256.fullmatch(old_ebpf["artifactSha256"]) is None
                or old_ebpf["attachMode"] not in (_LEGACY_ATTACH_MODES if old_is_v1 else ("lsm",))
                or value["oldDigest"] != old_ebpf["inputDigest"]
                or value["oldArtifactSha256"] != old_ebpf["artifactSha256"]
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
            tags = _decode_program_tags(old_ebpf["programTags"], legacy=old_is_v1)
            if tags is None:
                raise SharedProtectionError("shared_protection_state_conflict")
            old_ebpf = dict(old_ebpf)
            old_ebpf["programTags"] = tags
            value = dict(value)
            value["oldEbpf"] = old_ebpf
        else:
            raise SharedProtectionError("shared_protection_state_conflict")
        if "transaction" in value and (
            not isinstance(value["transaction"], str)
            or re.fullmatch(r"[0-9a-f]{32}", value["transaction"]) is None
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        if "rolledBack" in value and not isinstance(value["rolledBack"], bool):
            raise SharedProtectionError("shared_protection_state_conflict")
        if "errorCode" in value and (
            not isinstance(value["errorCode"], str)
            or re.fullmatch(r"(?:shared_protection|ebpf)_[a-z0-9_]{1,80}", value["errorCode"]) is None
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        if "failedDigest" in value and (
            not isinstance(value["failedDigest"], str)
            or _SHA256.fullmatch(value["failedDigest"]) is None
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        return value

    @classmethod
    def _is_legacy_accepted_transition_record(cls, value: Any) -> bool:
        exact_keys = {
            "schema",
            "phase",
            "oldDigest",
            "oldArtifactSha256",
            "newDigest",
            "newArtifactSha256",
        }
        if (
            not isinstance(value, dict)
            or set(value) != exact_keys
            or value.get("schema") != TRANSITION_SCHEMA
            or value.get("phase") != "accepted"
        ):
            return False
        old_digest = value["oldDigest"]
        old_sha = value["oldArtifactSha256"]
        old_ok = (old_digest is None and old_sha is None) or (
            isinstance(old_digest, str)
            and _SHA256.fullmatch(old_digest) is not None
            and isinstance(old_sha, str)
            and _SHA256.fullmatch(old_sha) is not None
        )
        return (
            old_ok
            and isinstance(value["newDigest"], str)
            and _SHA256.fullmatch(value["newDigest"]) is not None
            and isinstance(value["newArtifactSha256"], str)
            and _SHA256.fullmatch(value["newArtifactSha256"]) is not None
        )

    def _transition_read(self) -> Optional[dict[str, Any]]:
        script = rf'''
set -eu
p={TRANSITION_PATH!r}
if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf 'ABSENT\n'; exit 0; fi
[ -f "$p" ] && [ ! -L "$p" ]
[ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ]
printf 'PRESENT\n'
base64 < "$p"
'''
        proc = self.runtime._engine_host_shell(script, timeout=15)
        lines = (proc.stdout or "").splitlines()
        if proc.returncode != 0 or not lines:
            raise SharedProtectionError("shared_protection_state_conflict")
        if lines[0] == "ABSENT":
            return None
        if lines[0] != "PRESENT":
            raise SharedProtectionError("shared_protection_state_conflict")
        try:
            raw = base64.b64decode("".join(lines[1:]), validate=True)
            if len(raw) > 65536:
                raise ValueError
            data = json.loads(raw)
        except (ValueError, json.JSONDecodeError) as exc:
            raise SharedProtectionError("shared_protection_state_conflict") from exc
        canonical = self._canonical(data)
        if self._is_legacy_accepted_transition_record(data):
            if raw not in {canonical, canonical + b"\n"}:
                raise SharedProtectionError("shared_protection_state_conflict")
            return dict(data)
        if raw != canonical + b"\n":
            raise SharedProtectionError("shared_protection_state_conflict")
        return self._validate_transition_record(data)
    def _transition_write(
        self,
        phase: str,
        previous: Optional[Mapping[str, Any]],
        desired_input: str,
        desired_artifact_sha256: str,
        *,
        inputs: Optional[ProtectionInputs] = None,
        artifacts: Optional[BuildArtifacts] = None,
        new_kmod: Optional[Mapping[str, Any]] = None,
        **extra: Any,
    ) -> None:
        if inputs is None or (artifacts is None and new_kmod is None):
            raise SharedProtectionError("shared_protection_transition_record_failed")
        old_schema: Optional[str] = None
        old_kmod: Optional[dict[str, Any]] = None
        old_ebpf: Optional[dict[str, Any]] = None
        if isinstance(previous, Mapping):
            old_schema = str(previous.get("schema") or "")
            raw_old_kmod = previous.get("kmod")
            raw_old_ebpf = previous.get("ebpf")
            if isinstance(raw_old_kmod, Mapping) and isinstance(raw_old_ebpf, Mapping):
                old_kmod = {
                    "inputDigest": str(raw_old_kmod["inputDigest"]),
                    "artifactSha256": str(raw_old_kmod["artifactSha256"]),
                    "buildId": str(raw_old_kmod["buildId"]),
                }
                old_ebpf = {
                    "inputDigest": str(raw_old_ebpf["inputDigest"]),
                    "artifactSha256": str(raw_old_ebpf["artifactSha256"]),
                    "attachMode": str(raw_old_ebpf["attachMode"]),
                    "programTags": _decode_program_tags(
                        raw_old_ebpf["programTags"],
                        legacy=old_schema == LEGACY_V1_SCHEMA,
                    ),
                }
        target_kmod = (
            {
                "inputDigest": str(new_kmod["inputDigest"]),
                "artifactSha256": str(new_kmod["artifactSha256"]),
                "buildId": str(new_kmod["buildId"]),
            }
            if isinstance(new_kmod, Mapping)
            else {
                "inputDigest": inputs.kmod_input_digest,
                "artifactSha256": artifacts.kmod_sha256,
                "buildId": artifacts.kmod_build_id,
            }
        )
        record: dict[str, Any] = {
            "schema": TRANSITION_SCHEMA,
            "phase": phase,
            "engineId": inputs.engine_id,
            "kernelDigest": inputs.kernel_digest,
            "oldSchema": old_schema,
            "oldDigest": old_ebpf["inputDigest"] if old_ebpf is not None else None,
            "oldArtifactSha256": old_ebpf["artifactSha256"] if old_ebpf is not None else None,
            "oldKmod": old_kmod,
            "oldEbpf": old_ebpf,
            "newDigest": desired_input,
            "newArtifactSha256": desired_artifact_sha256,
            "newKmod": target_kmod,
            "newEbpf": {
                "inputDigest": desired_input,
                "artifactSha256": desired_artifact_sha256,
            },
            **extra,
        }
        validated = self._validate_transition_record(record)
        payload = base64.b64encode(self._canonical(validated) + b"\n").decode("ascii")
        transaction = secrets.token_hex(8)
        script = rf'''
set -eu
parent={STATE_PARENT!r}
base={STATE_DIRECTORY!r}
p={TRANSITION_PATH!r}
tmp="$base/.transition.{transaction}.tmp"
if [ -e "$parent" ]; then
    [ -d "$parent" ] && [ ! -L "$parent" ] && [ "$(stat -c '%u:%g:%a' "$parent")" = '0:0:755' ]
else
    install -d -o root -g root -m 0755 "$parent"
fi
if [ -e "$base" ]; then
    [ -d "$base" ] && [ ! -L "$base" ] && [ "$(stat -c '%u:%g:%a' "$base")" = '0:0:700' ]
else
    install -d -o root -g root -m 0700 "$base"
fi
umask 077
rm -f "$tmp"
printf %s {payload!r} | base64 -d > "$tmp"
chown 0:0 "$tmp"
chmod 0600 "$tmp"
[ ! -L "$tmp" ] && [ "$(stat -c '%u:%g:%a:%h' "$tmp")" = '0:0:600:1' ]
sync -f "$tmp"
mv -f "$tmp" "$p"
sync -f "$base"
'''
        proc = self.runtime._engine_host_shell(script, timeout=15)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_transition_record_failed")

    def _transition_remove(self, *, remove_legacy: bool = False) -> None:
        legacy_rm = (
            f"legacy={LEGACY_V1_STATE_PATH!r}\n"
            "if [ -e \"$legacy\" ] || [ -L \"$legacy\" ]; then rm -f -- \"$legacy\"; fi\n"
            if remove_legacy
            else ""
        )
        script = rf'''
set -eu
base={STATE_DIRECTORY!r}
p={TRANSITION_PATH!r}
if [ -e "$p" ] || [ -L "$p" ]; then
    [ -f "$p" ] && [ ! -L "$p" ]
    [ "$(stat -c '%u:%g:%a:%h' "$p")" = '0:0:600:1' ]
    rm -f -- "$p"
fi
{legacy_rm}test ! -e "$p"
sync -f "$base"
'''
        proc = self.runtime._engine_host_shell(script, timeout=15)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_transition_record_failed")

    def _ebpf_lkg_valid(
        self,
        previous: Optional[Mapping[str, Any]],
    ) -> bool:
        legacy = previous is not None and previous.get("schema") == LEGACY_V1_SCHEMA
        current = self._native_ebpf_status(legacy=legacy)
        if current.get("loaded") is not True:
            return current.get("pinsAbsent") is True
        if previous is None or not isinstance(previous.get("ebpf"), Mapping):
            return False
        ebpf = previous["ebpf"]
        return (
            self._ebpf_status_matches_record(current, ebpf, legacy=legacy)
            and self._artifact_valid("ebpf", ebpf["inputDigest"], ebpf["artifactSha256"])
            and self._current_loader_valid(ebpf["artifactSha256"])
        )

    @staticmethod
    def _kmod_status_matches_record(
        status: Mapping[str, Any],
        record: Mapping[str, Any],
        *,
        legacy: bool = False,
    ) -> bool:
        if (
            status.get("loaded") is not True
            or status.get("digest") != record["inputDigest"]
            or status.get("artifactSha256") != record["artifactSha256"]
            or status.get("buildId") != record["buildId"]
        ):
            return False
        if not legacy:
            return status.get("ok") is True
        if "legacyOk" in status:
            return status.get("legacyOk") is True
        return (
            status.get("probes", []) == []
            and status.get("hasActiveProbes", False) is False
            and status.get("hasStatfsAbi", False) is False
        )

    @staticmethod
    def _ebpf_status_matches_record(
        status: Mapping[str, Any],
        record: Mapping[str, Any],
        *,
        legacy: bool = False,
    ) -> bool:
        ready = (
            status.get("ok") is True
            if not legacy
            else (
                status.get("legacyOk") is True
                if "legacyOk" in status
                else status.get("ok") is True
            )
        )
        return (
            ready
            and status.get("digest") == record["inputDigest"]
            and status.get("artifactSha256") == record["artifactSha256"]
            and status.get("attach") == record["attachMode"]
            and status.get("programTags") == record["programTags"]
        )

    @staticmethod
    def _is_replaceable_preflag_v2_kmod(
        status: Mapping[str, Any],
        record: Mapping[str, Any],
    ) -> bool:
        return (
            status.get("loaded") is True
            and status.get("digest") == record["inputDigest"]
            and status.get("artifactSha256") == record["artifactSha256"]
            and status.get("buildId") == record["buildId"]
            and status.get("probes") == list(KMOD_PROBES)
            and (
                status.get("statfsSymbol") == "statfs_by_dentry"
                or status.get("statfsAbi") == "dentry_int"
            )
        )

    def _verify_previous_lkg(
        self,
        previous: Mapping[str, Any],
        inputs: ProtectionInputs,
        kmod: Mapping[str, Any],
        ebpf: Mapping[str, Any],
    ) -> None:
        legacy = previous.get("schema") == LEGACY_V1_SCHEMA
        old_kmod = previous.get("kmod")
        old_ebpf = previous.get("ebpf")
        kmod_matches = (
            isinstance(old_kmod, Mapping)
            and (
                self._kmod_status_matches_record(kmod, old_kmod, legacy=legacy)
                or (
                    not legacy
                    and self._is_replaceable_preflag_v2_kmod(kmod, old_kmod)
                )
            )
        )
        if (
            not isinstance(old_kmod, Mapping)
            or not isinstance(old_ebpf, Mapping)
            or previous.get("engineId") != inputs.engine_id
            or previous.get("kernelDigest") != inputs.kernel_digest
            or (kmod.get("loaded") is True and not kmod_matches)
            or (
                ebpf.get("loaded") is True
                and not self._ebpf_status_matches_record(ebpf, old_ebpf, legacy=legacy)
            )
            or (
                ebpf.get("loaded") is False
                and ebpf.get("pinsAbsent") is not True
            )
            or not self._artifact_valid("kmod", old_kmod["inputDigest"], old_kmod["artifactSha256"])
            or not self._artifact_valid("ebpf", old_ebpf["inputDigest"], old_ebpf["artifactSha256"])
            or (
                ebpf.get("loaded") is True
                and not self._current_loader_valid(old_ebpf["artifactSha256"])
            )
        ):
            raise SharedProtectionError("shared_protection_rollback_unverified")

    def _recover_transition(
        self,
        transition: Mapping[str, Any],
        previous: Optional[Mapping[str, Any]],
        inputs: ProtectionInputs,
        inventory: RuntimeInventory,
        kmod: Mapping[str, Any],
        ebpf: Mapping[str, Any],
    ) -> tuple[str, Optional[Mapping[str, Any]], dict[str, Any], dict[str, Any], Optional[str]]:
        if self._is_legacy_accepted_transition_record(transition):
            expected_inventory = {
                "modules": list(KMOD_MODULES),
                "links": list(EBPF_LINKS),
                "maps": list(EBPF_MAPS),
                "probes": [*KMOD_PROBES, *EBPF_PROBES],
            }
            if (
                previous is None
                or previous.get("schema") != SCHEMA
                or previous.get("inventory") != expected_inventory
                or previous.get("engineId") != inputs.engine_id
                or previous.get("kernelDigest") != inputs.kernel_digest
                or previous["ebpf"]["inputDigest"] != transition["newDigest"]
                or previous["ebpf"]["artifactSha256"] != transition["newArtifactSha256"]
                or not self._kmod_status_matches_record(kmod, previous["kmod"], legacy=False)
                or not self._ebpf_status_matches_record(ebpf, previous["ebpf"], legacy=False)
                or not self._artifact_valid(
                    "kmod",
                    previous["kmod"]["inputDigest"],
                    previous["kmod"]["artifactSha256"],
                )
                or not self._artifact_valid(
                    "ebpf",
                    previous["ebpf"]["inputDigest"],
                    previous["ebpf"]["artifactSha256"],
                )
                or not self._current_loader_valid(previous["ebpf"]["artifactSha256"])
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
            self._transition_remove()
            return "continue", previous, dict(kmod), dict(ebpf), None
        if (
            transition["engineId"] != inputs.engine_id
            or transition["kernelDigest"] != inputs.kernel_digest
        ):
            raise SharedProtectionError("shared_protection_state_conflict")
        t_new_kmod = transition["newKmod"]
        t_new_ebpf = transition["newEbpf"]
        t_old_kmod = transition["oldKmod"]
        t_old_ebpf = transition["oldEbpf"]
        old_schema = transition["oldSchema"]
        old_is_v1 = old_schema == LEGACY_V1_SCHEMA
        phase = str(transition["phase"])

        if previous is not None and previous.get("schema") == SCHEMA:
            if (
                phase == "accepted"
                and transition.get("rolledBack") is not True
                and t_new_kmod == previous.get("kmod")
                and t_new_ebpf["inputDigest"] == previous["ebpf"]["inputDigest"]
                and t_new_ebpf["artifactSha256"] == previous["ebpf"]["artifactSha256"]
            ):
                matches_published = (
                    self._kmod_status_matches_record(kmod, previous["kmod"], legacy=False)
                    and self._ebpf_status_matches_record(ebpf, previous["ebpf"], legacy=False)
                    and self._artifact_valid("kmod", previous["kmod"]["inputDigest"], previous["kmod"]["artifactSha256"])
                    and self._artifact_valid("ebpf", previous["ebpf"]["inputDigest"], previous["ebpf"]["artifactSha256"])
                    and self._current_loader_valid(previous["ebpf"]["artifactSha256"])
                )
                both_unloaded = (
                    kmod.get("loaded") is False
                    and ebpf.get("loaded") is False
                    and ebpf.get("pinsAbsent") is True
                )
                if matches_published or both_unloaded:
                    self._transition_remove(remove_legacy=True)
                    return "continue", previous, dict(kmod), dict(ebpf), None
                raise SharedProtectionError("shared_protection_state_conflict")
            if (
                old_schema != SCHEMA
                or t_old_kmod != previous.get("kmod")
                or t_old_ebpf != previous.get("ebpf")
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
        elif previous is not None and previous.get("schema") == LEGACY_V1_SCHEMA:
            if (
                previous.get("engineId") != inputs.engine_id
                or previous.get("kernelDigest") != inputs.kernel_digest
                or old_schema != LEGACY_V1_SCHEMA
                or t_old_kmod != previous.get("kmod")
                or t_old_ebpf != previous.get("ebpf")
            ):
                raise SharedProtectionError("shared_protection_state_conflict")
        else:
            if old_schema is not None:
                raise SharedProtectionError("shared_protection_state_conflict")

        live_kmod = dict(kmod)
        live_ebpf = dict(ebpf)
        tx_id = transition.get("transaction")
        if (
            phase == "candidate-loaded"
            and isinstance(tx_id, str)
            and live_ebpf.get("loaded") is False
            and live_ebpf.get("pinsAbsent") is not True
            and self._artifact_valid("ebpf", t_new_ebpf["inputDigest"], t_new_ebpf["artifactSha256"])
        ):
            self._run_script(
                self._ebpf_command(
                    "discard",
                    input_digest=t_new_ebpf["inputDigest"],
                    artifact_sha256=t_new_ebpf["artifactSha256"],
                    transaction=tx_id,
                ),
                timeout=60,
            )
            live_kmod, live_ebpf, _ = self._observe(inputs)

        kmod_is_new = self._kmod_status_matches_record(live_kmod, t_new_kmod, legacy=False)
        kmod_is_old = t_old_kmod is not None and self._kmod_status_matches_record(
            live_kmod, t_old_kmod, legacy=old_is_v1
        )
        kmod_is_unloaded = live_kmod.get("loaded") is False
        if not (kmod_is_new or kmod_is_old or kmod_is_unloaded):
            raise SharedProtectionError("shared_protection_state_conflict")

        ebpf_tags = _decode_program_tags(live_ebpf.get("programTags"))
        ebpf_is_new = (
            live_ebpf.get("ok") is True
            and live_ebpf.get("loaded") is True
            and live_ebpf.get("digest") == t_new_ebpf["inputDigest"]
            and live_ebpf.get("artifactSha256") == t_new_ebpf["artifactSha256"]
            and live_ebpf.get("attach") == "lsm"
            and ebpf_tags is not None
        )
        ebpf_is_old = t_old_ebpf is not None and self._ebpf_status_matches_record(
            live_ebpf, t_old_ebpf, legacy=old_is_v1
        )
        ebpf_is_unloaded = (
            live_ebpf.get("loaded") is False and live_ebpf.get("pinsAbsent") is True
        )
        if not (ebpf_is_new or ebpf_is_old or ebpf_is_unloaded):
            raise SharedProtectionError("shared_protection_state_conflict")

        if (
            phase in {"accepted", "candidate-loaded"}
            and transition.get("rolledBack") is not True
            and kmod_is_new
            and ebpf_is_new
            and ebpf_tags is not None
        ):
            candidate_artifacts_valid = (
                self._artifact_valid("kmod", t_new_kmod["inputDigest"], t_new_kmod["artifactSha256"])
                and self._artifact_valid("ebpf", t_new_ebpf["inputDigest"], t_new_ebpf["artifactSha256"])
                and self._current_loader_valid(t_new_ebpf["artifactSha256"])
            )
            if candidate_artifacts_valid:
                candidate_expected = self._deployment_digest(
                    inputs.engine_id,
                    inputs.kernel_digest,
                    t_new_kmod["inputDigest"],
                    t_new_ebpf["inputDigest"],
                )
                candidate_inputs = ProtectionInputs(
                    engine_id=inputs.engine_id,
                    kernel_digest=inputs.kernel_digest,
                    kmod_input_digest=t_new_kmod["inputDigest"],
                    ebpf_input_digest=t_new_ebpf["inputDigest"],
                    expected_digest=candidate_expected,
                )
                candidate_artifacts = BuildArtifacts(
                    transaction="0" * 32,
                    kmod_build_id=t_new_kmod["buildId"],
                    kmod_sha256=t_new_kmod["artifactSha256"],
                    ebpf_sha256=t_new_ebpf["artifactSha256"],
                )
                if candidate_inputs == inputs and self.inputs() != inputs:
                    raise SharedProtectionError("shared_protection_inputs_changed")
                self._write_record(
                    candidate_inputs,
                    candidate_artifacts,
                    "lsm",
                    ebpf_tags,
                )
                published = self._read_record()
                if not self._record_valid_for(
                    published,
                    candidate_inputs,
                    candidate_expected,
                    "lsm",
                    t_new_kmod["artifactSha256"],
                    t_new_ebpf["artifactSha256"],
                    t_new_kmod["buildId"],
                    ebpf_tags,
                ):
                    raise SharedProtectionError("shared_protection_deployment_unverified")
                if candidate_inputs == inputs:
                    return "published", published, live_kmod, live_ebpf, None
                return "continue", published, live_kmod, live_ebpf, None
            if phase == "accepted":
                raise SharedProtectionError("shared_protection_state_conflict")

        if phase == "accepted":
            if transition.get("rolledBack") is True:
                if previous is not None and kmod_is_old and ebpf_is_old:
                    if (
                        self._artifact_valid("kmod", t_old_kmod["inputDigest"], t_old_kmod["artifactSha256"])
                        and self._artifact_valid("ebpf", t_old_ebpf["inputDigest"], t_old_ebpf["artifactSha256"])
                        and self._current_loader_valid(t_old_ebpf["artifactSha256"])
                    ):
                        self._transition_remove()
                        return "continue", previous, live_kmod, live_ebpf, None
                elif previous is None and kmod_is_unloaded and ebpf_is_unloaded:
                    self._transition_remove()
                    return "continue", None, live_kmod, live_ebpf, None
            raise SharedProtectionError("shared_protection_state_conflict")

        # Interrupted mid-transition or rollback: restore full verified previous
        # pair (or clean unloaded state for fresh install) before proceeding.
        already_at_previous = (
            previous is not None
            and kmod_is_old
            and ebpf_is_old
            and self._artifact_valid("kmod", t_old_kmod["inputDigest"], t_old_kmod["artifactSha256"])
            and self._artifact_valid("ebpf", t_old_ebpf["inputDigest"], t_old_ebpf["artifactSha256"])
            and self._current_loader_valid(t_old_ebpf["artifactSha256"])
        ) or (previous is None and kmod_is_unloaded and ebpf_is_unloaded)
        if already_at_previous:
            self._transition_remove()
            if phase == "rolling-back":
                return (
                    "rolled_back",
                    previous,
                    live_kmod,
                    live_ebpf,
                    str(transition.get("errorCode") or "shared_protection_transition_rolled_back"),
                )
            return "continue", previous, live_kmod, live_ebpf, None

        if inventory.active_count:
            return "maintenance_required", previous, live_kmod, live_ebpf, None

        if previous is not None and (
            not self._artifact_valid("kmod", t_old_kmod["inputDigest"], t_old_kmod["artifactSha256"])
            or not self._artifact_valid("ebpf", t_old_ebpf["inputDigest"], t_old_ebpf["artifactSha256"])
        ):
            raise SharedProtectionError("shared_protection_rollback_unverified")

        rollback_error = str(
            transition.get("errorCode") or "shared_protection_transition_rolled_back"
        )
        if phase != "rolling-back":
            self._transition_write(
                "rolling-back",
                previous,
                t_new_ebpf["inputDigest"],
                t_new_ebpf["artifactSha256"],
                inputs=inputs,
                new_kmod=t_new_kmod,
                errorCode=rollback_error,
            )

        if previous is None:
            if ebpf_is_new:
                unloaded = self._run_script(
                    self._ebpf_command(
                        "unload",
                        artifact_sha256=t_new_ebpf["artifactSha256"],
                        maintenance=True,
                        preserve_record=True,
                    ),
                    timeout=120,
                )
                if unloaded.get("ok") is not True:
                    raise SharedProtectionError("shared_protection_rollback_unverified")
            if kmod_is_new and not self._restore_kmod(None):
                raise SharedProtectionError("shared_protection_rollback_unverified")
        else:
            if not ebpf_is_old:
                unload_sha = t_new_ebpf["artifactSha256"] if ebpf_is_new else None
                if not self._restore_ebpf(previous, unload_candidate_sha=unload_sha):
                    raise SharedProtectionError("shared_protection_rollback_unverified")
            if not kmod_is_old:
                if not self._restore_kmod(previous, fallback_kmod=t_new_kmod):
                    raise SharedProtectionError("shared_protection_rollback_unverified")

        final_kmod, final_ebpf, _ = self._observe(inputs)
        if previous is None:
            restored_ok = (
                final_kmod.get("loaded") is False
                and final_ebpf.get("loaded") is False
                and final_ebpf.get("pinsAbsent") is True
            )
        else:
            restored_ok = (
                self._kmod_status_matches_record(final_kmod, t_old_kmod, legacy=old_is_v1)
                and self._ebpf_status_matches_record(final_ebpf, t_old_ebpf, legacy=old_is_v1)
                and self._current_loader_valid(t_old_ebpf["artifactSha256"])
            )
        if not restored_ok:
            raise SharedProtectionError("shared_protection_rollback_unverified")
        self._transition_remove()
        if phase == "rolling-back":
            return "rolled_back", previous, final_kmod, final_ebpf, rollback_error
        return "continue", previous, final_kmod, final_ebpf, None

    def _ebpf_nonatomic_transition(
        self,
        desired_input: str,
        desired_artifact_sha256: str,
        previous: Optional[Mapping[str, Any]],
        *,
        inputs: Optional[ProtectionInputs] = None,
        artifacts: Optional[BuildArtifacts] = None,
        defer_accept: bool = False,
    ) -> dict[str, Any]:
        def record_phase(phase_name: str, **extra: Any) -> None:
            if inputs is not None and artifacts is not None:
                self._transition_write(
                    phase_name,
                    previous,
                    desired_input,
                    desired_artifact_sha256,
                    inputs=inputs,
                    artifacts=artifacts,
                    **extra,
                )

        if not self._ebpf_lkg_valid(previous):
            return {
                "ok": False,
                "error": "shared_protection_rollback_unverified",
                "rollbackVerified": False,
            }
        prior_ebpf = previous["ebpf"] if previous is not None else {}
        unloaded = self._run_script(
            self._ebpf_command(
                "unload",
                artifact_sha256=prior_ebpf.get("artifactSha256"),
                maintenance=True,
                preserve_record=True,
            ),
            timeout=120,
        )
        if unloaded.get("ok") is not True:
            return unloaded
        record_phase("old-unloaded")
        transaction = secrets.token_hex(16)
        desired_args = {
            "input_digest": desired_input,
            "artifact_sha256": desired_artifact_sha256,
            "transaction": transaction,
        }
        for action in ("stage", "prove", "activate"):
            result = self._run_script(
                self._ebpf_command(action, **desired_args),
                timeout=120,
            )
            if result.get("ok") is not True:
                self._run_script(
                    self._ebpf_command("discard", **desired_args),
                    timeout=60,
                )
                raw_error = str(result.get("error") or "")
                error_code = (
                    raw_error
                    if re.fullmatch(r"(?:shared_protection|ebpf)_[a-z0-9_]{1,80}", raw_error)
                    else "shared_protection_ebpf_replacement_failed"
                )
                record_phase(
                    "rolling-back",
                    errorCode=error_code,
                    failedDigest=desired_input,
                )
                if self._restore_ebpf(previous):
                    return {
                        "ok": False,
                        "error": error_code,
                        "rollbackVerified": True,
                    }
                return {
                    "ok": False,
                    "error": "shared_protection_rollback_unverified",
                    "rollbackVerified": False,
                }
            if action == "stage":
                record_phase("candidate-loaded", transaction=transaction)
        if not defer_accept:
            record_phase("accepted")
        return result

    def _restore_ebpf(
        self,
        previous: Optional[Mapping[str, Any]],
        *,
        unload_candidate_sha: Optional[str] = None,
    ) -> bool:
        if unload_candidate_sha is not None:
            unloaded = self._run_script(
                self._ebpf_command(
                    "unload",
                    artifact_sha256=unload_candidate_sha,
                    maintenance=True,
                    preserve_record=True,
                ),
                timeout=120,
            )
            if unloaded.get("ok") is not True:
                return False
        if previous is None:
            return self._native_ebpf_status().get("pinsAbsent") is True
        old_input = str(previous["ebpf"].get("inputDigest"))
        old_sha = str(previous["ebpf"].get("artifactSha256"))
        if (
            _SHA256.fullmatch(old_input) is None
            or _SHA256.fullmatch(old_sha) is None
            or not self._artifact_valid("ebpf", old_input, old_sha)
        ):
            return False
        transaction = secrets.token_hex(16)
        old_args = {
            "input_digest": old_input,
            "artifact_sha256": old_sha,
            "transaction": transaction,
        }
        for action in ("stage", "prove", "activate"):
            result = self._run_script(
                self._ebpf_command(action, **old_args),
                timeout=120,
            )
            if result.get("ok") is not True:
                self._run_script(
                    self._ebpf_command("discard", **old_args),
                    timeout=60,
                )
                return False
        legacy = previous.get("schema") == LEGACY_V1_SCHEMA
        status = self._native_ebpf_status(legacy=legacy)
        return self._ebpf_status_matches_record(status, previous["ebpf"], legacy=legacy) and self._current_loader_valid(old_sha)

    def _rollback_input_drift(
        self,
        previous: Optional[Mapping[str, Any]],
        inputs: ProtectionInputs,
        artifacts: BuildArtifacts,
        *,
        kmod_changed: bool,
        ebpf_changed: bool,
    ) -> bool:
        restored = True
        if ebpf_changed:
            if previous is not None:
                restored = (
                    self._restore_ebpf(
                        previous,
                        unload_candidate_sha=artifacts.ebpf_sha256,
                    )
                    and restored
                )
            else:
                unloaded = self._run_script(
                    self._ebpf_command(
                        "unload",
                        input_digest=inputs.ebpf_input_digest,
                        artifact_sha256=artifacts.ebpf_sha256,
                        maintenance=True,
                        preserve_record=True,
                    ),
                    timeout=120,
                )
                restored = unloaded.get("ok") is True and restored
        if kmod_changed:
            restored = (
                self._restore_kmod(previous, inputs, artifacts)
                and restored
            )
        return restored


    def _write_record(
        self,
        inputs: ProtectionInputs,
        artifacts: BuildArtifacts,
        attach_mode: str,
        program_tags: Mapping[str, str],
    ) -> None:
        record = {
            "schema": SCHEMA,
            "engineId": inputs.engine_id,
            "kernelDigest": inputs.kernel_digest,
            "expectedDigest": inputs.expected_digest,
            "currentDigest": inputs.expected_digest,
            "lastKnownGoodDigest": inputs.expected_digest,
            "inventory": {
                "modules": list(KMOD_MODULES),
                "links": list(EBPF_LINKS),
                "maps": list(EBPF_MAPS),
                "probes": [*KMOD_PROBES, *EBPF_PROBES],
            },
            "kmod": {
                "inputDigest": inputs.kmod_input_digest,
                "artifactSha256": artifacts.kmod_sha256,
                "buildId": artifacts.kmod_build_id,
            },
            "ebpf": {
                "inputDigest": inputs.ebpf_input_digest,
                "artifactSha256": artifacts.ebpf_sha256,
                "attachMode": attach_mode,
                "programTags": program_tags,
            },
        }
        self._validate_record(record)
        encoded = base64.b64encode(self._canonical(record) + b"\n").decode("ascii")
        transaction = secrets.token_hex(16)
        script = rf'''
set -eu
parent={STATE_PARENT!r}
base={STATE_DIRECTORY!r}
p={STATE_PATH!r}
legacy={LEGACY_V1_STATE_PATH!r}
transition={TRANSITION_PATH!r}
t="$base/.v2.{transaction}.tmp"
if [ -e "$parent" ]; then
    [ -d "$parent" ] && [ ! -L "$parent" ] && [ "$(stat -c '%u:%g:%a' "$parent")" = '0:0:755' ]
else
    install -d -o root -g root -m 0755 "$parent"
fi
if [ -e "$base" ]; then
    [ -d "$base" ] && [ ! -L "$base" ] && [ "$(stat -c '%u:%g:%a' "$base")" = '0:0:700' ]
else
    install -d -o root -g root -m 0700 "$base"
fi
umask 077
printf %s {encoded!r} | base64 -d > "$t"
chown root:root "$t"; chmod 0600 "$t"
[ ! -L "$t" ] && [ "$(stat -c '%u:%g:%a:%h' "$t")" = '0:0:600:1' ]
sync -f "$t"
mv -f "$t" "$p"
rm -f -- "$legacy" "$transition"
sync -f "$base"
'''
        proc = self.runtime._engine_host_shell(script, timeout=30)
        if proc.returncode != 0:
            raise SharedProtectionError("shared_protection_state_publish_failed")

    def register_runtime_scope_locked(
        self,
        container_id: str,
        *,
        release_pivot: bool,
    ) -> dict[str, Any]:
        """Register container's netns in BPF LSM + kmod and optionally release pivot barrier."""
        if re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            return {"ok": False, "error": "shared_protection_scope_invalid"}
        try:
            container, _err = self.runtime._owned_container_record(timeout=10)
        except BaseException:
            return {"ok": False, "error": "shared_protection_runtime_unavailable"}
        if not isinstance(container, Mapping) or container.get("Id") != container_id:
            return {"ok": False, "error": "shared_protection_runtime_unavailable"}
        state = container.get("State")
        pid = state.get("Pid") if isinstance(state, Mapping) else None
        host_config = container.get("HostConfig")
        network_mode = (
            host_config.get("NetworkMode") if isinstance(host_config, Mapping) else None
        )
        if (
            not isinstance(state, Mapping)
            or state.get("Running") is not True
            or not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid <= 0
            or not isinstance(network_mode, str)
            or network_mode in {"host", "none"}
            or network_mode.startswith("container:")
        ):
            return {"ok": False, "error": "shared_protection_runtime_unavailable"}

        expected_nonce = self.runtime._runtime_scope_nonce()
        if (
            not isinstance(expected_nonce, str)
            or re.fullmatch(r"[0-9a-f]{32}", expected_nonce) is None
        ):
            return {"ok": False, "error": "shared_protection_scope_nonce_missing"}
        release_block = (
            r'''
i=0
while [ "$i" -lt 600 ]; do
    [ -d "/proc/$pid" ] && grep -q "$cid" "/proc/$pid/cgroup" || exit 3
    [ "$(awk '{print $22}' "/proc/$pid/stat")" = "$pid_start" ] || exit 3
    stage="/proc/$pid/root/mnt/vendor/persist_staging"
    if [ -d "$stage" ] && [ ! -L "$stage" ] && [ -f "$stage/.pivot_waiting" ] && [ ! -L "$stage/.pivot_waiting" ]; then
        [ "$(cat "$stage/.pivot_waiting")" = "$expected_nonce" ] || exit 7
        t="$stage/.scope_registered.tmp"
        f="$stage/.scope_registered"
        (
            umask 077
            rm -f "$t"
            printf '%s\n' "$expected_nonce" > "$t"
            chown 0:0 "$t"
            chmod 0600 "$t"
            mv -f "$t" "$f"
        )
        break
    fi
    i=$((i + 1))
    sleep 0.05
done
[ "$i" -lt 600 ] || exit 5
'''
            if release_pivot
            else ""
        )
        import shlex
        from .archetypes import ArchetypeError, DEFAULT_ARCHETYPE, load_archetype

        rt_cfg = getattr(self.runtime, "cfg", None)
        rt_ctx = getattr(self.runtime, "context", None)
        arch_id = getattr(rt_cfg, "device_archetype", DEFAULT_ARCHETYPE) if rt_cfg is not None else DEFAULT_ARCHETYPE
        project_root = getattr(rt_ctx, "project_root", None) if rt_ctx is not None else None
        default_mount_source = "/dev/block/platform/14700000.ufs/by-name/userdata"
        soc_family = "google_gs"
        data_mount_source = default_mount_source
        try:
            arch = load_archetype(
                arch_id,
                Path(project_root)
                if isinstance(project_root, (Path, str))
                else Path(__file__).resolve().parents[2],
            )
            uname_release = arch.kernel_release
            uname_version = arch.kernel_version
            if arch.soc_family in ("google_gs", "qcom_sm"):
                soc_family = arch.soc_family
            storage = arch.profile.get("storage")
            raw_mount_source = (
                storage.get("mountSource") if isinstance(storage, Mapping) else None
            )
            if (
                isinstance(raw_mount_source, str)
                and len(raw_mount_source) < 96
                and raw_mount_source.startswith("/dev/block/platform/")
                and raw_mount_source.endswith("/by-name/userdata")
                and len(raw_mount_source)
                > len("/dev/block/platform/") + len("/by-name/userdata")
                and ".." not in raw_mount_source
                and "//" not in raw_mount_source
                and "/." not in raw_mount_source
                and not any(ch.isspace() for ch in raw_mount_source)
            ):
                data_mount_source = raw_mount_source
        except (ArchetypeError, OSError, ValueError):
            uname_release = "5.10.107-android13-4-00001-g6f2c7c7f0f0e-ab9012097"
            uname_version = "#1 SMP PREEMPT Wed Oct 5 04:00:00 UTC 2022"
        quoted_release = shlex.quote(uname_release)
        quoted_version = shlex.quote(uname_version)
        quoted_soc = shlex.quote(soc_family)
        quoted_scope_payload = shlex.quote(
            f"1 soc_family={soc_family} data_mount_source={data_mount_source}"
        )
        script = rf'''
set -eu
pid={pid}
cid={container_id!r}
expected_nonce={expected_nonce!r}
pid_start=$(awk '{{print $22}}' "/proc/$pid/stat")
loader=/var/lib/xenoid/shared-protection/current/xenoid-ebpf-loader
[ -x "$loader" ] && [ ! -L "$loader" ]
[ -d "/proc/$pid" ]
grep -q "$cid" "/proc/$pid/cgroup"
nonce=$(tr '\0' '\n' < "/proc/$pid/cmdline" | sed -n 's/^xenoid[.]scope_nonce=//p')
[ "$nonce" = "$expected_nonce" ] || exit 7
exec 8<"/proc/$pid/ns/mnt"
exec 9<"/proc/$pid/ns/net"
net_link=$(readlink /proc/self/fd/9)
init_link=$(readlink /proc/1/ns/net)
[ "$net_link" != "$init_link" ] || exit 6
net_cookie=$(nsenter --net=/proc/self/fd/9 -- python3 -c 'import socket,struct; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); print(struct.unpack("Q",s.getsockopt(socket.SOL_SOCKET,71,8))[0])')
case "$net_cookie" in ''|*[!0-9]*|0|1) exit 6;; esac
cgroup_rel=$(awk -F: '$1 == "0" {{print $3; exit}}' "/proc/$pid/cgroup")
case "$cgroup_rel" in /*) ;; *) exit 6;; esac
cgroup_path="/sys/fs/cgroup$cgroup_rel"
[ -d "$cgroup_path" ] && [ ! -L "$cgroup_path" ]
for other in $(docker ps -q --no-trunc); do
    [ "$other" = "$cid" ] && continue
    other_pid=$(docker inspect --format '{{{{.State.Pid}}}}' "$other")
    case "$other_pid" in ''|*[!0-9]*|0) continue;; esac
    if [ -e "/proc/$other_pid/ns/net" ] && [ "$(readlink "/proc/$other_pid/ns/net")" = "$net_link" ]; then exit 4; fi
done
"$loader" register-scope "$net_cookie" "$cid" "$cgroup_path" {quoted_release} {quoted_version} {quoted_soc} >/dev/null
nsenter --net=/proc/self/fd/9 -- sh -c '
set -eu
printf %s "$1" > {RUNTIME_SCOPE_PARAM}
[ "$(cat {RUNTIME_SCOPE_PARAM})" = 1 ]
' _ {quoted_scope_payload}
if ! {{ [ -d "/proc/$pid" ] && grep -q "$cid" "/proc/$pid/cgroup" && [ "$(awk '{{print $22}}' "/proc/$pid/stat")" = "$pid_start" ] && [ "$(readlink "/proc/$pid/ns/net")" = "$net_link" ]; }}; then
    "$loader" unregister-scope "$cid" >/dev/null 2>&1 || true
    nsenter --net=/proc/self/fd/9 -- sh -c 'printf %s 0 > {RUNTIME_SCOPE_PARAM}' 2>/dev/null || true
    exit 3
fi
{release_block}
printf '{{"ok":true,"netnsCookie":%s,"cgroupPath":"%s"}}\n' "$net_cookie" "$cgroup_path"
'''
        proc = self.runtime._engine_host_shell(script, timeout=45)
        if proc.returncode == 3:
            return {"ok": False, "error": "shared_protection_scope_ownership_lost"}
        if proc.returncode == 4:
            return {"ok": False, "error": "shared_protection_scope_namespace_shared"}
        if proc.returncode == 5:
            return {"ok": False, "error": "shared_protection_pivot_barrier_timeout"}
        if proc.returncode == 7:
            return {"ok": False, "error": "shared_protection_scope_epoch_mismatch"}
        if proc.returncode != 0:
            return {"ok": False, "error": "shared_protection_scope_register_failed"}
        parsed = self._last_json(proc.stdout or "")
        if parsed.get("ok") is not True:
            return {"ok": False, "error": "shared_protection_scope_register_failed"}
        return {
            "ok": True,
            "containerId": container_id,
            "netnsCookie": parsed.get("netnsCookie"),
            "runtimeEpochNonce": expected_nonce,
            "pivotReleased": release_pivot,
        }

    def register_runtime_scope(self, container_id: str, deadline: float) -> dict[str, Any]:
        if self.runtime._shared_protection_capability is not None:
            return self.register_runtime_scope_locked(container_id, release_pivot=False)
        try:
            with self.runtime._shared_protection_engine_lock():
                remaining = bounded_timeout(max(0.001, deadline - time.monotonic()))
                if remaining is None:
                    return {"ok": False, "error": "shared_protection_scope_register_timeout"}
                return self.register_runtime_scope_locked(container_id, release_pivot=False)
        except BaseException as exc:
            return {
                "ok": False,
                "error": self._safe_error(exc, "shared_protection_scope_register_failed"),
            }

    def ensure_runtime_scope(self, container_id: str) -> dict[str, Any]:
        return self.register_runtime_scope(container_id, time.monotonic() + 45.0)

    def unregister_runtime_scope(self, container_id: str, deadline: Optional[float] = None) -> dict[str, Any]:
        if re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            return {"ok": False, "error": "shared_protection_scope_invalid"}
        try:
            if self.runtime._shared_protection_capability is not None:
                return self._run_script(
                    self._ebpf_command("unregister-scope", container_id=container_id),
                    timeout=30,
                )
            with self.runtime._shared_protection_engine_lock():
                return self._run_script(
                    self._ebpf_command("unregister-scope", container_id=container_id),
                    timeout=30,
                )
        except BaseException:
            return {"ok": False, "error": "shared_protection_scope_unregister_failed"}
    def _statfs_fsid_leaf(self) -> dict[str, Any]:
        """Read the instance-local staged FSID leaf from the owned container."""
        read = self.runtime.docker_exec(
            [
                "sh",
                "-c",
                f"test ! -e {STATFS_FSID_LEAF} || "
                f"{{ test -f {STATFS_FSID_LEAF} && test ! -L {STATFS_FSID_LEAF} "
                f"&& cat {STATFS_FSID_LEAF}; }}",
            ],
            timeout=10,
        )
        if read.get("ok") is not True:
            return {
                "ok": False,
                "code": "statfs_fsid_leaf_unreadable",
                "error": "statfs_fsid_leaf_unreadable",
            }
        value = str(read.get("stdout") or "").strip()
        if not value:
            return {"ok": True, "value": None}
        if re.fullmatch(r"[0-9a-f]{16}", value) is None:
            return {
                "ok": False,
                "code": "statfs_fsid_leaf_invalid",
                "error": "statfs_fsid_leaf_invalid",
            }
        return {"ok": True, "value": value}

    def _statfs_fsid_container_exec(
        self,
        container_id: str,
        args: Sequence[str],
        *,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Execute a read-only proof against one already-inspected container.
        Pinning the container ID prevents a concurrent recreate from making a
        namespace proof or parameter readback silently target its successor.
        """
        if re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            return {"ok": False}
        try:
            seconds = bounded_timeout(timeout) or timeout
            result = run_bounded(
                [*self.runtime.docker_base_cmd(), "exec", container_id, *args],
                cwd=self.project_root,
                deadline=time.monotonic() + max(0.001, seconds),
                env=self.runtime.docker_env(),
                cancelled=getattr(self.runtime, "cancellation_event", None),
                project_root=self.project_root,
            )
        except BaseException:
            return {"ok": False}
        return {
            "ok": result.state == "passed" and result.returncode == 0,
            "stdout": result.stdout_tail,
            "stderr": result.stderr_tail,
        }

    def _statfs_fsid_netns_target(self) -> dict[str, Any]:
        """Prove the owned container's current network-namespace identity.
        The container-ID-scoped ``readlink /proc/self/ns/net`` pins the exact
        namespace the container lives in; the engine host then requires the
        inspected PID's namespace link and cgroup membership to match at
        commit time, so a recycled PID can never redirect the write. The
        lease-owned network mode also proves the container never shares its
        network namespace with the host or another container.
        """
        unavailable = {
            "ok": False,
            "code": "statfs_fsid_runtime_not_running",
            "error": "statfs_fsid_runtime_not_running",
        }
        try:
            container, _error = self.runtime._owned_container_record(timeout=10)
        except BaseException:
            return dict(unavailable)
        if not isinstance(container, Mapping):
            return dict(unavailable)
        state = container.get("State")
        pid = state.get("Pid") if isinstance(state, Mapping) else None
        container_id = container.get("Id")
        host_config = container.get("HostConfig")
        network_mode = (
            host_config.get("NetworkMode") if isinstance(host_config, Mapping) else None
        )
        if (
            not isinstance(state, Mapping)
            or state.get("Running") is not True
            or not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid <= 0
            or not isinstance(container_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
            or not isinstance(network_mode, str)
            or network_mode in {"host", "none"}
            or network_mode.startswith("container:")
        ):
            return dict(unavailable)
        probe = self._statfs_fsid_container_exec(
            container_id, ["readlink", "/proc/self/ns/net"]
        )
        netns = str(probe.get("stdout") or "").strip() if probe.get("ok") is True else ""
        if re.fullmatch(r"net:\[[0-9]+\]", netns) is None:
            return dict(unavailable)
        return {"ok": True, "pid": pid, "containerId": container_id, "netns": netns}

    def _set_statfs_fsid_locked(self, fsid_hex: str) -> dict[str, Any]:
        staged = self.runtime.docker_exec(
            [
                "sh",
                "-c",
                "set -eu; d=/data/local/tmp/xenoid-profile; "
                "f=$d/statfs_fsid; t=$d/.statfs_fsid.new; "
                "mkdir -p \"$d\"; umask 077; rm -f -- \"$t\"; "
                f"printf '%s\\n' {fsid_hex} > \"$t\"; "
                "chown 0:0 \"$t\"; chmod 0644 \"$t\"; sync; "
                "mv -f \"$t\" \"$f\"; sync",
            ],
            timeout=10,
        )
        if staged.get("ok") is not True:
            return {"ok": False, "code": "statfs_fsid_stage_failed", "error": "statfs_fsid_stage_failed"}
        target = self._statfs_fsid_netns_target()
        if target.get("ok") is not True:
            return target
        pid = target["pid"]
        container_id = target["containerId"]
        netns = target["netns"]
        script = f'''
set -eu
netns=/proc/{pid}/ns/net
[ -e "$netns" ]
exec 9<"$netns"
pinned_netns=/proc/self/fd/9
grep -q {container_id} /proc/{pid}/cgroup
[ "$(readlink "$pinned_netns")" = "{netns}" ]
for other in $(docker ps -q --no-trunc); do
    [ "$other" = "{container_id}" ] && continue
    other_pid=$(docker inspect --format '{{{{.State.Pid}}}}' "$other")
    case "$other_pid" in ''|*[!0-9]*|0) exit 4;; esac
    if [ -e "/proc/$other_pid/ns/net" ] && [ "$(readlink "/proc/$other_pid/ns/net")" = "{netns}" ]; then exit 4; fi
done
nsenter --net="$pinned_netns" -- sh -c '
set -eu
printf %s {fsid_hex} > {STATFS_FSID_PARAM}
[ "$(cat {STATFS_FSID_PARAM})" = "{fsid_hex}" ]
'
if ! {{ [ -e "$netns" ] && grep -q {container_id} /proc/{pid}/cgroup && [ "$(readlink "$netns")" = "{netns}" ]; }}; then
    nsenter --net="$pinned_netns" -- sh -c 'printf %s 1 > {STATFS_FSID_RESET_PARAM}' || true
    exit 3
fi
'''
        proc = self.runtime._engine_host_shell(script, timeout=30)
        if proc.returncode == 3:
            return {"ok": False, "code": "statfs_fsid_ownership_lost", "error": "statfs_fsid_ownership_lost"}
        if proc.returncode == 4:
            return {"ok": False, "code": "statfs_fsid_namespace_shared", "error": "statfs_fsid_namespace_shared"}
        if proc.returncode != 0:
            return {"ok": False, "code": "statfs_fsid_param_failed", "error": "statfs_fsid_param_failed"}
        verify = self._statfs_fsid_container_exec(
            container_id, ["cat", STATFS_FSID_PARAM]
        )
        if verify.get("ok") is not True or str(verify.get("stdout") or "").strip() != fsid_hex:
            return {"ok": False, "code": "statfs_fsid_verify_failed", "error": "statfs_fsid_verify_failed"}
        return {"ok": True, "fsid": fsid_hex}

    def set_statfs_fsid(self, fsid_hex: str) -> dict[str, Any]:
        """Publish one /data ``f_fsid`` to the kernel and userland layers.
        The kmod keeps the identity per network namespace and accepts writes
        only from a namespace owning rmnet_data0, so the commit enters this
        instance's container network namespace through the fd-pinned
        ``/proc/<pid>/ns/net`` link. Staging and kernel publication are both
        serialized by the shared-protection engine lock, preventing two
        concurrent callers from leaving the leaf and kernel out of sync. A
        host or global write is never accepted. The shim and zygote layers
        read the staged instance-local leaf at process start, so processes
        created after this call report the new value and a zygote restart
        makes it universal. All zeroes are the pass-through default and are
        not a valid published identity.
        """
        if re.fullmatch(r"[0-9a-f]{16}", fsid_hex) is None:
            return {"ok": False, "code": "statfs_fsid_invalid", "error": "statfs_fsid_invalid"}
        if int(fsid_hex, 16) == 0:
            return {"ok": False, "code": "statfs_fsid_invalid", "error": "statfs_fsid_invalid"}
        try:
            with self.runtime._shared_protection_engine_lock():
                return self._set_statfs_fsid_locked(fsid_hex)
        except BaseException:
            return {"ok": False, "code": "statfs_fsid_unavailable", "error": "statfs_fsid_unavailable"}

    def republish_statfs_fsid(self) -> dict[str, Any]:
        """Replay the instance-local staged FSID into the current netns.
        After a container create, start, or recreate the new network
        namespace starts zeroed; the staged leaf is the durable per-instance
        record. An absent or all-zero leaf means the identity was never
        rotated and is a no-op; a malformed nonempty leaf fails closed.
        """
        try:
            with self.runtime._shared_protection_engine_lock():
                leaf = self._statfs_fsid_leaf()
                if leaf.get("ok") is not True:
                    return {"ok": False, "code": leaf["code"], "error": leaf["code"], "published": False}
                value = leaf["value"]
                if value is None:
                    return {"ok": True, "published": False, "reason": "absent"}
                if int(value, 16) == 0:
                    return {"ok": True, "published": False, "reason": "zero"}
                published = self._set_statfs_fsid_locked(value)
                if published.get("ok") is not True:
                    return {**published, "published": False}
                return {"ok": True, "published": True, "fsid": value}
        except BaseException:
            return {
                "ok": False,
                "code": "statfs_fsid_unavailable",
                "error": "statfs_fsid_unavailable",
                "published": False,
            }

    def _statfs_fsid_status_locked(self) -> dict[str, Any]:
        """Compare the staged FSID leaf with the kernel value in this
        instance's current network namespace; a diverged result forces a
        republish before the runtime can be considered ready.
        """
        leaf = self._statfs_fsid_leaf()
        if leaf.get("ok") is not True:
            code = leaf.get("code", "statfs_fsid_unavailable")
            return {
                "ok": False,
                "code": code,
                "error": code,
                "running": False,
                "staged": None,
                "stagedValid": False,
                "kernel": None,
                "published": False,
                "diverged": False,
            }
        staged = leaf["value"]
        result: dict[str, Any] = {
            "ok": True,
            "running": False,
            "staged": staged,
            "stagedValid": True,
            "kernel": None,
            "published": False,
            "diverged": False,
        }
        target = self._statfs_fsid_netns_target()
        if target.get("ok") is not True:
            return result
        result["running"] = True
        verify = self._statfs_fsid_container_exec(
            target["containerId"], ["cat", STATFS_FSID_PARAM]
        )
        kernel = str(verify.get("stdout") or "").strip() if verify.get("ok") is True else ""
        if re.fullmatch(r"[0-9a-f]{16}", kernel) is None:
            result["ok"] = False
            result["code"] = result["error"] = "statfs_fsid_kernel_unavailable"
            return result
        result["kernel"] = kernel
        if staged is not None and int(staged, 16) != 0:
            result["published"] = kernel == staged
            result["diverged"] = kernel != staged
        else:
            result["published"] = int(kernel, 16) == 0
            result["diverged"] = int(kernel, 16) != 0
        return result

    def statfs_fsid_status(self) -> dict[str, Any]:
        """Return a coherent staged-versus-kernel FSID status snapshot."""
        if self.runtime._shared_protection_capability is not None:
            return self._statfs_fsid_status_locked()
        try:
            with self.runtime._shared_protection_engine_lock():
                return self._statfs_fsid_status_locked()
        except BaseException:
            return {
                "ok": False,
                "code": "statfs_fsid_unavailable",
                "error": "statfs_fsid_unavailable",
                "running": False,
                "staged": None,
                "stagedValid": False,
                "kernel": None,
                "published": False,
                "diverged": False,
            }

    def prepare(self) -> dict[str, Any]:
        try:
            with self.runtime._shared_protection_engine_lock():
                inputs = self.inputs()
                artifacts = self._build(inputs)
                if self.inputs() != inputs:
                    raise SharedProtectionError(
                        "shared_protection_inputs_changed"
                    )
                self._publish_build(inputs, artifacts)
                if self.inputs() != inputs:
                    raise SharedProtectionError(
                        "shared_protection_inputs_changed"
                    )
                return {
                    "ok": True,
                    "scope": "engine-host",
                    "engineId": inputs.engine_id,
                    "expectedDigest": inputs.expected_digest,
                    "kmodArtifactSha256": artifacts.kmod_sha256,
                    "ebpfArtifactSha256": artifacts.ebpf_sha256,
                }
        except BaseException as exc:
            return {
                "ok": False,
                "scope": "engine-host",
                "engineId": None,
                "expectedDigest": None,
                "error": self._safe_error(
                    exc,
                    "shared_protection_build_failed",
                ),
            }

    def unload_ebpf(self, *, maintenance: bool) -> dict[str, Any]:
        if not maintenance:
            return {
                "ok": False,
                "scope": "engine-host",
                "error": "shared_protection_maintenance_required",
            }
        try:
            with self.runtime._shared_protection_engine_lock():
                inventory = self._runtime_inventory()
                if inventory.active_count:
                    raise SharedProtectionError("shared_protection_in_use")
                record = self._read_record()
                if (
                    record is None
                    or not isinstance(record.get("ebpf"), Mapping)
                    or not isinstance(record.get("kmod"), Mapping)
                ):
                    raise SharedProtectionError("shared_protection_state_invalid")
                ebpf = record["ebpf"]
                kmod = record["kmod"]
                ebpf_input = str(ebpf.get("inputDigest"))
                ebpf_sha = str(ebpf.get("artifactSha256"))
                kmod_input = str(kmod.get("inputDigest"))
                kmod_sha = str(kmod.get("artifactSha256"))
                native_ebpf = self._native_ebpf_status()
                native_kmod = self._native_kmod_status()
                ebpf_loaded = native_ebpf.get("loaded") is True
                if (
                    not self._artifact_valid("ebpf", ebpf_input, ebpf_sha)
                    or not self._artifact_valid("kmod", kmod_input, kmod_sha)
                    or (ebpf_loaded and not self._ebpf_status_matches_record(native_ebpf, ebpf))
                    or (not ebpf_loaded and native_ebpf.get("pinsAbsent") is not True)
                    or native_kmod.get("ok") is not True
                    or native_kmod.get("digest") != kmod_input
                    or native_kmod.get("artifactSha256") != kmod_sha
                    or native_kmod.get("buildId") != kmod.get("buildId")
                ):
                    raise SharedProtectionError(
                        "shared_protection_rollback_unverified"
                    )
                ebpf_result = self._run_script(
                    self._ebpf_command(
                        "unload",
                        artifact_sha256=ebpf_sha,
                        maintenance=True,
                        preserve_record=True,
                    ),
                    timeout=120,
                )
                if ebpf_result.get("ok") is not True:
                    return ebpf_result
                kmod_result = self._run_script(
                    [
                        *self.runtime.build_kmod_command(),
                        "--unload",
                        "--maintenance",
                    ],
                    timeout=120,
                )
                if kmod_result.get("ok") is not True:
                    if ebpf_loaded and not self._restore_ebpf(record):
                        raise SharedProtectionError(
                            "shared_protection_rollback_unverified"
                        )
                    return kmod_result
                removed = self.runtime._engine_host_shell(
                    f"set -eu; p={STATE_PATH!r}; legacy={LEGACY_V1_STATE_PATH!r}; "
                    "[ -f \"$p\" ] && [ ! -L \"$p\" ] && "
                    "[ \"$(stat -c '%u:%g:%a:%h' \"$p\")\" = '0:0:600:1' ]; "
                    "rm -f -- \"$p\" \"$legacy\"; "
                    "test ! -e \"$p\" && test ! -e \"$legacy\"; "
                    f"sync -f {STATE_DIRECTORY!r}",
                    timeout=30,
                )
                if removed.returncode != 0:
                    raise SharedProtectionError(
                        "shared_protection_state_publish_failed"
                    )
                return {
                    "ok": True,
                    "scope": "engine-host",
                    "engineId": record.get("engineId"),
                    "unloaded": ["ebpf", "kmod"],
                }
        except BaseException as exc:
            return {
                "ok": False,
                "scope": "engine-host",
                "engineId": None,
                "error": self._safe_error(
                    exc,
                    "shared_protection_unload_failed",
                ),
            }

    def ensure(self, expected_digest: Optional[str] = None) -> dict[str, Any]:
        try:
            # The kmod registers a kprobe on binder_transaction at insmod time,
            # and binder/binderfs state feeds the protection inputs. On a fresh
            # engine host the binder module is absent, so ensure it before the
            # inputs snapshot instead of between snapshot and install.
            binder = self.runtime.ensure_binder()
            if binder.get("ok") is not True:
                raise SharedProtectionError("shared_protection_binder_unavailable")
            inputs = self.inputs()
            if expected_digest is not None and (
                _SHA256.fullmatch(expected_digest) is None
                or expected_digest != inputs.expected_digest
            ):
                raise SharedProtectionError("shared_protection_inputs_changed")
            with self.runtime._shared_protection_engine_lock():
                inputs = self.inputs()
                if expected_digest is not None and expected_digest != inputs.expected_digest:
                    raise SharedProtectionError("shared_protection_inputs_changed")
                inventory = self._runtime_inventory()
                try:
                    previous = self._read_record()
                except SharedProtectionError as exc:
                    if exc.code != "shared_protection_state_invalid":
                        raise
                    previous = None
                if previous is None:
                    previous = self._read_legacy_v1_record()
                transition = self._transition_read()
                kmod, ebpf, current = self._observe(inputs)
                if transition is not None:
                    action, previous, kmod, ebpf, recovery_error = self._recover_transition(
                        transition,
                        previous,
                        inputs,
                        inventory,
                        kmod,
                        ebpf,
                    )
                    current = (
                        self._deployment_digest(
                            inputs.engine_id,
                            inputs.kernel_digest,
                            str(kmod["digest"]),
                            str(ebpf["digest"]),
                        )
                        if kmod.get("ok") is True and ebpf.get("ok") is True
                        else None
                    )
                    if action == "published":
                        return {
                            "ok": True,
                            "scope": "engine-host",
                            "engineId": inputs.engine_id,
                            "expectedDigest": inputs.expected_digest,
                            "currentDigest": inputs.expected_digest,
                            "reused": False,
                            "replacementRequired": False,
                        }
                    if action == "maintenance_required":
                        return {
                            "ok": False,
                            "scope": "engine-host",
                            "engineId": inputs.engine_id,
                            "expectedDigest": inputs.expected_digest,
                            "currentDigest": current,
                            "reused": False,
                            "replacementRequired": True,
                            "error": "shared_protection_reload_requires_maintenance",
                        }
                    if action == "rolled_back":
                        return {
                            "ok": False,
                            "scope": "engine-host",
                            "engineId": inputs.engine_id,
                            "expectedDigest": inputs.expected_digest,
                            "currentDigest": current,
                            "reused": False,
                            "replacementRequired": True,
                            "rollbackVerified": True,
                            "error": recovery_error or "shared_protection_transition_rolled_back",
                        }
                elif previous is not None and previous.get("schema") == LEGACY_V1_SCHEMA:
                    self._verify_previous_lkg(previous, inputs, kmod, ebpf)
                if (
                    previous is None
                    and kmod.get("loaded") is True
                    and kmod.get("digest") is None
                ):
                    if ebpf.get("loaded") is True:
                        raise SharedProtectionError(
                            "shared_protection_state_conflict"
                        )
                    if inventory.active_count:
                        return {
                            "ok": False,
                            "scope": "engine-host",
                            "engineId": inputs.engine_id,
                            "expectedDigest": inputs.expected_digest,
                            "currentDigest": current,
                            "reused": False,
                            "replacementRequired": True,
                            "error": "shared_protection_reload_requires_maintenance",
                        }
                    kmod = self._unload_unbound_legacy_kmod()
                    current = None
                self._validate_transition_state(
                    previous,
                    inputs,
                    kmod,
                    ebpf,
                )
                if self._record_valid_for(
                    previous,
                    inputs,
                    current,
                    ebpf.get("attach"),
                    kmod.get("artifactSha256"),
                    ebpf.get("artifactSha256"),
                    kmod.get("buildId"),
                    ebpf.get("programTags"),
                ):
                    return {
                        "ok": True,
                        "scope": "engine-host",
                        "engineId": inputs.engine_id,
                        "expectedDigest": inputs.expected_digest,
                        "currentDigest": current,
                        "reused": True,
                        "replacementRequired": False,
                    }

                artifacts = self._build(inputs)
                if self.inputs() != inputs:
                    raise SharedProtectionError(
                        "shared_protection_inputs_changed"
                    )
                self._publish_build(inputs, artifacts)
                if self.inputs() != inputs:
                    raise SharedProtectionError(
                        "shared_protection_inputs_changed"
                    )
                kmod_changed = (
                    kmod.get("ok") is not True
                    or kmod.get("digest") != inputs.kmod_input_digest
                    or kmod.get("artifactSha256") != artifacts.kmod_sha256
                    or kmod.get("buildId") != artifacts.kmod_build_id
                )
                ebpf_changed = (
                    ebpf.get("ok") is not True
                    or ebpf.get("digest") != inputs.ebpf_input_digest
                    or ebpf.get("artifactSha256") != artifacts.ebpf_sha256
                )
                if (kmod_changed or ebpf_changed) and inventory.active_count:
                    return {
                        "ok": False,
                        "scope": "engine-host",
                        "engineId": inputs.engine_id,
                        "expectedDigest": inputs.expected_digest,
                        "currentDigest": current,
                        "reused": False,
                        "replacementRequired": True,
                        "error": "shared_protection_reload_requires_maintenance",
                    }

                transition_started = False
                previous_kmod_was_preflag = (
                    previous is not None
                    and previous.get("schema") == SCHEMA
                    and isinstance(previous.get("kmod"), Mapping)
                    and self._is_replaceable_preflag_v2_kmod(kmod, previous["kmod"])
                )
                if kmod_changed or ebpf_changed:
                    if previous is not None:
                        self._verify_previous_lkg(previous, inputs, kmod, ebpf)
                    self._transition_write(
                        "prepared",
                        previous,
                        inputs.ebpf_input_digest,
                        artifacts.ebpf_sha256,
                        inputs=inputs,
                        artifacts=artifacts,
                    )
                    transition_started = True

                if kmod_changed:
                    installed = self._install_kmod(inputs, artifacts, previous)
                    if installed.get("ok") is not True:
                        error = str(installed.get("error") or "shared_protection_kmod_replacement_failed")
                        old_is_v1 = previous is not None and previous.get("schema") == LEGACY_V1_SCHEMA
                        if installed.get("rollbackVerified") is True:
                            self._transition_remove()
                        elif installed.get("rollbackVerified") is None:
                            post_kmod = self._native_kmod_status(legacy=old_is_v1)
                            untouched = (
                                (previous is None and post_kmod.get("loaded") is False)
                                or (
                                    previous is not None
                                    and (
                                        (
                                            kmod.get("loaded") is False
                                            and post_kmod.get("loaded") is False
                                        )
                                        or self._kmod_status_matches_record(
                                            post_kmod,
                                            previous["kmod"],
                                            legacy=old_is_v1,
                                        )
                                        or (
                                            previous_kmod_was_preflag
                                            and self._is_replaceable_preflag_v2_kmod(
                                                post_kmod,
                                                previous["kmod"],
                                            )
                                        )
                                    )
                                )
                            )
                            if untouched:
                                self._transition_remove()
                            else:
                                error = "shared_protection_rollback_unverified"
                        else:
                            error = "shared_protection_rollback_unverified"
                        raise SharedProtectionError(error)

                if ebpf_changed:
                    transitioned = self._ebpf_transition(
                        inputs.ebpf_input_digest,
                        artifacts.ebpf_sha256,
                        active_count=inventory.active_count,
                        previous=previous,
                        inputs=inputs,
                        artifacts=artifacts,
                        defer_accept=True,
                    )
                    if transitioned.get("ok") is not True:
                        old_is_v1 = previous is not None and previous.get("schema") == LEGACY_V1_SCHEMA
                        ebpf_restored = transitioned.get("rollbackVerified") is True
                        if not ebpf_restored and transitioned.get("rollbackVerified") is None:
                            post_ebpf = self._native_ebpf_status(legacy=old_is_v1)
                            ebpf_restored = (
                                (
                                    previous is None
                                    and post_ebpf.get("loaded") is False
                                    and post_ebpf.get("pinsAbsent") is True
                                )
                                or (
                                    previous is not None
                                    and (
                                        (
                                            ebpf.get("loaded") is False
                                            and post_ebpf.get("loaded") is False
                                            and post_ebpf.get("pinsAbsent") is True
                                        )
                                        or (
                                            self._ebpf_status_matches_record(
                                                post_ebpf,
                                                previous["ebpf"],
                                                legacy=old_is_v1,
                                            )
                                            and self._current_loader_valid(
                                                previous["ebpf"]["artifactSha256"]
                                            )
                                        )
                                    )
                                )
                            )
                        if kmod_changed:
                            kmod_restored = (
                                False
                                if previous_kmod_was_preflag
                                else self._restore_kmod(previous, inputs, artifacts)
                            )
                        else:
                            kmod_restored = True
                        if not (ebpf_restored and kmod_restored):
                            raise SharedProtectionError("shared_protection_rollback_unverified")
                        self._transition_remove()
                        raise SharedProtectionError(
                            str(transitioned.get("error") or "shared_protection_ebpf_replacement_failed")
                        )

                final_kmod, final_ebpf, final_digest = self._observe(inputs)
                if (
                    final_digest != inputs.expected_digest
                    or final_kmod.get("digest") != inputs.kmod_input_digest
                    or final_kmod.get("artifactSha256") != artifacts.kmod_sha256
                    or final_kmod.get("buildId") != artifacts.kmod_build_id
                    or final_ebpf.get("digest") != inputs.ebpf_input_digest
                    or final_ebpf.get("artifactSha256") != artifacts.ebpf_sha256
                ):
                    raise SharedProtectionError("shared_protection_deployment_unverified")
                attach_mode = str(final_ebpf.get("attach") or "")
                if attach_mode != "lsm":
                    raise SharedProtectionError("shared_protection_deployment_unverified")
                program_tags = _decode_program_tags(final_ebpf.get("programTags"))
                if program_tags is None:
                    raise SharedProtectionError(
                        "shared_protection_deployment_unverified"
                    )
                if self.inputs() != inputs:
                    if transition_started:
                        self._transition_write(
                            "rolling-back",
                            previous,
                            inputs.ebpf_input_digest,
                            artifacts.ebpf_sha256,
                            inputs=inputs,
                            artifacts=artifacts,
                            errorCode="shared_protection_inputs_changed",
                        )
                    if previous_kmod_was_preflag and kmod_changed:
                        raise SharedProtectionError(
                            "shared_protection_rollback_unverified"
                        )
                    if not self._rollback_input_drift(
                        previous,
                        inputs,
                        artifacts,
                        kmod_changed=kmod_changed,
                        ebpf_changed=ebpf_changed,
                    ):
                        raise SharedProtectionError(
                            "shared_protection_rollback_unverified"
                        )
                    if transition_started:
                        self._transition_remove()
                    raise SharedProtectionError(
                        "shared_protection_inputs_changed"
                    )
                if transition_started:
                    self._transition_write(
                        "accepted",
                        previous,
                        inputs.ebpf_input_digest,
                        artifacts.ebpf_sha256,
                        inputs=inputs,
                        artifacts=artifacts,
                    )
                self._write_record(
                    inputs,
                    artifacts,
                    attach_mode,
                    program_tags,
                )
                published = self._read_record()
                if not self._record_valid_for(
                    published,
                    inputs,
                    final_digest,
                    final_ebpf.get("attach"),
                    final_kmod.get("artifactSha256"),
                    final_ebpf.get("artifactSha256"),
                    final_kmod.get("buildId"),
                    final_ebpf.get("programTags"),
                ):
                    raise SharedProtectionError("shared_protection_deployment_unverified")
                return {
                    "ok": True,
                    "scope": "engine-host",
                    "engineId": inputs.engine_id,
                    "expectedDigest": inputs.expected_digest,
                    "currentDigest": final_digest,
                    "reused": False,
                    "replacementRequired": False,
                }
        except BaseException as exc:
            return {
                "ok": False,
                "scope": "engine-host",
                "engineId": None,
                "expectedDigest": expected_digest,
                "currentDigest": None,
                "reused": False,
                "replacementRequired": True,
                "error": self._safe_error(exc, "shared_protection_ensure_failed"),
            }
