#!/usr/bin/env python3
"""Runtime-free contracts for the engine-host shared protection owner."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from typing import Any, Mapping, Optional
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from xenoid.backend import RuntimeManager  # noqa: E402

from xenoid.protection import (  # noqa: E402
    BuildArtifacts,
    EBPF_LINKS,
    EBPF_MAPS,
    EBPF_PROBES,
    EBPF_SCHEMA,
    KMOD_MODULES,
    KMOD_PROBES,
    LEGACY_V1_EBPF_SCHEMA,
    LEGACY_V1_INVENTORY,
    LEGACY_V1_SCHEMA,
    ProtectionInputs,
    RuntimeInventory,
    SCHEMA,
    SharedProtectionError,
    SharedProtectionManager,
    TRANSITION_SCHEMA,
)
from xenoid.convergence import _JOURNAL_KEYS  # noqa: E402

A = "a" * 64
B = "b" * 64
C = "c" * 64
D = "d" * 64
E = "e" * 64
F = "f" * 64


class FakeRuntime:
    def __init__(self, instance_id: str):
        self.context = SimpleNamespace(project_root=ROOT, instance_id=instance_id)
        self._shared_protection_capability: Optional[str] = None

    @contextmanager
    def _shared_protection_engine_lock(self):
        self._shared_protection_capability = A
        try:
            yield
        finally:
            self._shared_protection_capability = None

    def ensure_binder(self) -> dict[str, Any]:
        return {"ok": True, "skipped": True}


class Harness(SharedProtectionManager):
    def __init__(self, instance_id: str):
        super().__init__(FakeRuntime(instance_id))
        self.inventory = RuntimeInventory(0, False, A, 0)
        self.kmod: dict[str, Any] = {
            "ok": True,
            "loaded": True,
            "digest": D,
            "artifactSha256": F,
            "buildId": "2" * 40,
        }
        self.ebpf: dict[str, Any] = {
            "ok": True,
            "loaded": True,
            "digest": E,
            "artifactSha256": A,
            "attach": "lsm",
            "programTags": {name: "3" * 16 for name in EBPF_LINKS},
        }
        self.record: Optional[dict[str, Any]] = None
        self.legacy_record: Optional[dict[str, Any]] = None
        self.transition: Optional[dict[str, Any]] = None
        self.record_valid = True
        self.built = False
        self.deployed = False
        self.legacy_unloaded = False

    def inputs(self) -> ProtectionInputs:
        return ProtectionInputs(A, B, D, E, C)

    def _runtime_inventory(self) -> RuntimeInventory:
        return self.inventory

    def _observe(self, inputs: ProtectionInputs):
        current = (
            C
            if self.kmod.get("ok") is True
            and self.ebpf.get("ok") is True
            and self.kmod.get("digest") == D
            and self.ebpf.get("digest") == E
            else None
        )
        return dict(self.kmod), dict(self.ebpf), current

    def _read_record(self) -> Optional[dict[str, Any]]:
        return self.record

    def _read_legacy_v1_record(self) -> Optional[dict[str, Any]]:
        return self.legacy_record

    def _transition_read(self) -> Optional[dict[str, Any]]:
        if self.transition is None:
            return None
        if self._is_legacy_accepted_transition_record(self.transition):
            return dict(self.transition)
        return self._validate_transition_record(self.transition)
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
        assert inputs is not None and (artifacts is not None or new_kmod is not None)
        old_schema = str(previous.get("schema")) if isinstance(previous, Mapping) else None
        old_kmod = dict(previous["kmod"]) if isinstance(previous, Mapping) else None
        old_ebpf = dict(previous["ebpf"]) if isinstance(previous, Mapping) else None
        target_kmod = (
            dict(new_kmod)
            if isinstance(new_kmod, Mapping)
            else {
                "inputDigest": inputs.kmod_input_digest,
                "artifactSha256": artifacts.kmod_sha256,
                "buildId": artifacts.kmod_build_id,
            }
        )
        record = {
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
        self.transition = self._validate_transition_record(record)

    def _transition_remove(self, *, remove_legacy: bool = False) -> None:
        self.transition = None
        if remove_legacy:
            self.legacy_record = None

    def _artifact_valid(self, component: str, input_digest: str, expected_sha: str) -> bool:
        return True

    def _current_loader_valid(self, expected_sha: str) -> bool:
        return True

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
        return self.record_valid and current_digest == C

    def _build(self, inputs: ProtectionInputs) -> BuildArtifacts:
        self.built = True
        return BuildArtifacts("1" * 32, "2" * 40, F, A)

    def _publish_build(self, inputs, artifacts):
        return None

    def _install_kmod(self, inputs, artifacts, previous):
        self.deployed = True
        self.kmod = {
            "ok": True,
            "loaded": True,
            "digest": D,
            "artifactSha256": F,
            "buildId": "2" * 40,
        }
        return {"ok": True}

    def _ebpf_transition(self, desired_input, desired_artifact_sha256, **kwargs):
        self.deployed = True
        self.ebpf = {
            "ok": True,
            "loaded": True,
            "digest": E,
            "artifactSha256": A,
            "attach": "lsm",
            "programTags": {name: "3" * 16 for name in EBPF_LINKS},
        }
        return {"ok": True}

    def _unload_unbound_legacy_kmod(self):
        self.legacy_unloaded = True
        self.kmod = {
            "ok": False,
            "loaded": False,
            "digest": None,
            "artifactSha256": None,
        }
        return dict(self.kmod)

    def _write_record(self, inputs, artifacts, attach_mode, program_tags):
        self.record_valid = True
        self.record = valid_record()
        self.legacy_record = None
        self.transition = None
class StatfsRuntime:
    def __init__(self, instance_id: str, pid: int, container_id: str, netns: str):
        self.context = SimpleNamespace(project_root=ROOT, instance_id=instance_id)
        self._shared_protection_capability: Optional[str] = None
        self.pid = pid
        self.container_id = container_id
        self.netns = netns
        self.running = True
        self.network_mode = f"xenoid-{instance_id[-12:]}"
        self.leaf: Optional[str] = None
        self.kernel = "0000000000000000"
        self.engine_returncode = 0
        self.engine_scripts: list[str] = []
        self.exec_calls: list[list[str]] = []
        self.exec_capabilities: list[Optional[str]] = []
        self.exact_exec_calls: list[tuple[str, list[str]]] = []
        self.lock_entries = 0

    @contextmanager
    def _shared_protection_engine_lock(self):
        self.lock_entries += 1
        self._shared_protection_capability = A
        try:
            yield
        finally:
            self._shared_protection_capability = None

    def _owned_container_record(self, *, timeout=None):
        return {
            "Id": self.container_id,
            "State": {"Running": self.running, "Pid": self.pid},
            "HostConfig": {"NetworkMode": self.network_mode},
        }, ""

    def docker_exec(self, args, timeout=10):
        self.exec_capabilities.append(self._shared_protection_capability)
        self.exec_calls.append(list(args))
        rendered = " ".join(args)
        if args[:2] == ["sh", "-c"] and "printf '%s\\n'" in rendered:
            match = __import__("re").search(r"printf '%s\\n' ([0-9a-f]{16})", rendered)
            if match:
                self.leaf = match.group(1)
                return {"ok": True, "stdout": ""}
        if args[:2] == ["sh", "-c"] and "cat " in rendered:
            return {"ok": True, "stdout": "" if self.leaf is None else self.leaf + "\n"}
        return {"ok": False, "stdout": ""}

    def _engine_host_shell(self, script, timeout=30):
        self.engine_scripts.append(script)
        if self.engine_returncode == 0:
            match = __import__("re").search(
                r"printf %s ([0-9a-f]{16}) > /sys/module/xenoid_kmod/parameters/statfs_fsid",
                script,
            )
            if match:
                self.kernel = match.group(1)
        return SimpleNamespace(returncode=self.engine_returncode, stdout="", stderr="")


class StatfsHarness(SharedProtectionManager):
    runtime: StatfsRuntime

    def __init__(self, instance_id: str, pid: int, container_id: str, netns: str):
        super().__init__(StatfsRuntime(instance_id, pid, container_id, netns))

    def _statfs_fsid_container_exec(self, container_id, args, *, timeout=10.0):
        self.runtime.exact_exec_calls.append((container_id, list(args)))
        if container_id != self.runtime.container_id:
            return {"ok": False, "stdout": ""}
        if args == ["readlink", "/proc/self/ns/net"]:
            return {"ok": True, "stdout": self.runtime.netns + "\n"}
        if args == ["cat", "/sys/module/xenoid_kmod/parameters/statfs_fsid"]:
            return {"ok": True, "stdout": self.runtime.kernel + "\n"}
        return {"ok": False, "stdout": ""}


def check_statfs_fsid_contracts() -> None:
    first = StatfsHarness(
        "00000000-0000-4000-8000-000000000001", 101, "1" * 64, "net:[1001]"
    )
    second = StatfsHarness(
        "00000000-0000-4000-8000-000000000002", 202, "2" * 64, "net:[2002]"
    )
    assert first.set_statfs_fsid("0123456789abcdef") == {
        "ok": True,
        "fsid": "0123456789abcdef",
    }
    assert second.set_statfs_fsid("fedcba9876543210") == {
        "ok": True,
        "fsid": "fedcba9876543210",
    }
    assert first.runtime.leaf == first.runtime.kernel == "0123456789abcdef"
    assert second.runtime.leaf == second.runtime.kernel == "fedcba9876543210"
    assert first.runtime.kernel != second.runtime.kernel
    assert "/proc/101/ns/net" in first.runtime.engine_scripts[0]
    assert "/proc/202/ns/net" in second.runtime.engine_scripts[0]
    assert first.runtime.exec_capabilities[0] == A
    assert second.runtime.exec_capabilities[0] == A
    assert "net:[1001]" in first.runtime.engine_scripts[0]
    assert "net:[2002]" in second.runtime.engine_scripts[0]
    assert first.runtime.lock_entries == second.runtime.lock_entries == 1
    assert ("1" * 64, ["cat", "/sys/module/xenoid_kmod/parameters/statfs_fsid"]) in first.runtime.exact_exec_calls
    assert ("2" * 64, ["cat", "/sys/module/xenoid_kmod/parameters/statfs_fsid"]) in second.runtime.exact_exec_calls

    invalid = StatfsHarness(
        "00000000-0000-4000-8000-000000000003", 303, "3" * 64, "net:[3003]"
    )
    assert invalid.set_statfs_fsid("ABCDEF0123456789")["code"] == "statfs_fsid_invalid"
    assert invalid.set_statfs_fsid("0000000000000000")["code"] == "statfs_fsid_invalid"
    assert invalid.runtime.leaf is None and invalid.runtime.lock_entries == 0

    stopped = StatfsHarness(
        "00000000-0000-4000-8000-000000000004", 404, "4" * 64, "net:[4004]"
    )
    stopped.runtime.running = False
    assert stopped.set_statfs_fsid("1111111111111111")["code"] == "statfs_fsid_runtime_not_running"
    assert stopped.runtime.leaf == "1111111111111111"
    assert stopped.runtime.lock_entries == 1
    assert stopped.runtime.engine_scripts == []
    for bad_pid in (0, -1, True):
        bad = StatfsHarness(
            "00000000-0000-4000-8000-000000000005", bad_pid, "5" * 64, "net:[5005]"
        )
        assert bad.set_statfs_fsid("2222222222222222")["code"] == "statfs_fsid_runtime_not_running"
        assert bad.runtime.engine_scripts == []

    shared = StatfsHarness(
        "00000000-0000-4000-8000-000000000006", 606, "6" * 64, "net:[6006]"
    )
    shared.runtime.network_mode = "container:" + "1" * 64
    assert shared.set_statfs_fsid("3333333333333333")["code"] == "statfs_fsid_runtime_not_running"

    shared_runtime = StatfsHarness(
        "00000000-0000-4000-8000-000000000009", 909, "9" * 64, "net:[9009]"
    )
    shared_runtime.runtime.engine_returncode = 4
    assert shared_runtime.set_statfs_fsid("5555555555555555")["code"] == "statfs_fsid_namespace_shared"


    stale = StatfsHarness(
        "00000000-0000-4000-8000-000000000007", 707, "7" * 64, "net:[7007]"
    )
    stale.runtime.engine_returncode = 3
    assert stale.set_statfs_fsid("4444444444444444")["code"] == "statfs_fsid_ownership_lost"
    assert "statfs_fsid_reset" in stale.runtime.engine_scripts[0]

    empty = StatfsHarness(
        "00000000-0000-4000-8000-000000000008", 808, "8" * 64, "net:[8008]"
    )
    assert empty.republish_statfs_fsid() == {
        "ok": True,
        "published": False,
        "reason": "absent",
    }
    empty.runtime.leaf = "0000000000000000"
    assert empty.republish_statfs_fsid()["reason"] == "zero"
    empty.runtime.leaf = "not-a-valid-fsid"
    assert empty.republish_statfs_fsid()["code"] == "statfs_fsid_leaf_invalid"

    first.runtime.kernel = "0000000000000000"
    status = first.statfs_fsid_status()
    assert status["ok"] is True and status["diverged"] is True
    assert status["published"] is False
    assert first.republish_statfs_fsid()["published"] is True
    status = first.statfs_fsid_status()
    assert status["published"] is True and status["diverged"] is False


def valid_record() -> dict[str, Any]:
    digest = SharedProtectionManager._deployment_digest(A, B, D, E)
    return {
        "schema": SCHEMA,
        "engineId": A,
        "kernelDigest": B,
        "expectedDigest": digest,
        "currentDigest": digest,
        "lastKnownGoodDigest": digest,
        "inventory": {
            "modules": list(KMOD_MODULES),
            "links": list(EBPF_LINKS),
            "maps": list(EBPF_MAPS),
            "probes": [*KMOD_PROBES, *EBPF_PROBES],
        },
        "kmod": {
            "inputDigest": D,
            "artifactSha256": F,
            "buildId": "2" * 40,
        },
        "ebpf": {
            "inputDigest": E,
            "artifactSha256": A,
            "attachMode": "lsm",
            "programTags": {name: "3" * 16 for name in EBPF_LINKS},
        },
    }


def check_legacy_ebpf_migration() -> None:
    old_kmod = "7" * 64
    old_ebpf = "8" * 64
    wire_tags = "1" * 16 + "2" * 16 + "3" * 16 + "4" * 16
    old_digest = SharedProtectionManager._digest({
        "schema": LEGACY_V1_SCHEMA,
        "engineId": A,
        "kernelDigest": B,
        "kmodInputDigest": old_kmod,
        "ebpfInputDigest": old_ebpf,
        "inventory": LEGACY_V1_INVENTORY,
    })
    record_on_disk = {
        "schema": LEGACY_V1_SCHEMA,
        "engineId": A,
        "kernelDigest": B,
        "expectedDigest": old_digest,
        "currentDigest": old_digest,
        "lastKnownGoodDigest": old_digest,
        "inventory": LEGACY_V1_INVENTORY,
        "kmod": {"inputDigest": old_kmod, "artifactSha256": F, "buildId": "2" * 40},
        "ebpf": {"inputDigest": old_ebpf, "artifactSha256": A, "programTags": wire_tags, "attachMode": "fmod_ret"},
    }
    wire_status = {
        "ok": True,
        "schema": LEGACY_V1_EBPF_SCHEMA,
        "loaded": True,
        "digest": old_ebpf,
        "artifactSha256": A,
        "programTags": wire_tags,
        "attach": "fmod_ret",
        "links": LEGACY_V1_INVENTORY["links"],
        "maps": LEGACY_V1_INVENTORY["maps"],
        "probes": ["linkInventory", "unprivilegedDeny"],
    }

    class LoaderHarness(Harness):
        _read_legacy_v1_record = SharedProtectionManager._read_legacy_v1_record

        def __init__(self) -> None:
            super().__init__("00000000-0000-4000-8000-000000000001")
            self.record_valid = False
            self.kmod.update(ok=False, digest=old_kmod, buildId="2" * 40)
            self.ebpf = dict(wire_status)
            encoded = base64.b64encode(self._canonical(record_on_disk) + b"\n").decode("ascii")
            self.runtime._engine_host_shell = lambda script, timeout: SimpleNamespace(
                returncode=0, stdout=f"PRESENT\n{encoded}\n"
            )

        def _observe(self, inputs):
            ebpf = self._native_ebpf_status()
            current = C if self.kmod.get("digest") == D and ebpf.get("ok") is True else None
            return dict(self.kmod), ebpf, current

        def _ebpf_command(self, action, **kwargs):
            return [action]

        def _run_script(self, command, **kwargs):
            return self._last_json(json.dumps(self.ebpf)) if command == ["status"] else {"ok": True}

        def _artifact_valid(self, component, input_digest, expected_sha):
            return (component, input_digest, expected_sha) in {("kmod", old_kmod, F), ("ebpf", old_ebpf, A)}

        def _current_loader_valid(self, expected_sha):
            return expected_sha == A

        def _ebpf_transition(self, *args, **kwargs):
            if not self._ebpf_lkg_valid(kwargs["previous"]):
                return {"ok": False, "error": "shared_protection_rollback_unverified"}
            result = super()._ebpf_transition(*args, **kwargs)
            self.ebpf.update(schema=EBPF_SCHEMA, links=list(EBPF_LINKS), maps=list(EBPF_MAPS), probes=list(EBPF_PROBES))
            return result

    manager = LoaderHarness()
    old_record = manager._read_legacy_v1_record()
    assert old_record is not None
    assert manager._native_ebpf_status()["ok"] is False  # LKG is not current protection.
    assert manager._native_ebpf_status(legacy=True)["programTags"] == {
        "path": "1" * 16,
        "selinuxPermission": "2" * 16,
        "unameEntry": "3" * 16,
        "unameReturn": "4" * 16,
    }
    assert manager._ebpf_lkg_valid(old_record)
    assert manager._restore_ebpf(old_record)
    for changes in (
        {"ok": False},
        {"links": []},
        {"programTags": "5" * 64},
        {"programTags": "6" * 63},
        {"attach": "lsm"},
    ):
        manager.ebpf = {**wire_status, **changes}
        assert not manager._ebpf_lkg_valid(old_record), changes
        assert not manager._restore_ebpf(old_record), changes
    manager.ebpf = dict(wire_status)
    assert manager.ensure(C)["ok"] is True
    assert manager.record is not None and manager.record["schema"] == SCHEMA


def check_fresh_ebpf_transition() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-protection-contract-") as directory:
        fixture = Path(directory)
        engine_host = fixture / "engine"
        pin_root = engine_host / "sys/fs/bpf"
        pin_root.mkdir(parents=True)
        transport = fixture / "setsid"
        # Remap root transport to a temporary engine tree. The wrapper still
        # runs its real pin observation, executable selection and verification.
        transport.write_text(f"#!{sys.executable}\n" + r'''
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import sys

root = Path(os.environ["TEST_ENGINE_ROOT"])
cmd, *args = sys.argv[sys.argv.index("sudo") + 2:]
if cmd == "docker":
    if (root / "docker-unavailable").exists():
        raise SystemExit(1)
    raise SystemExit(0)
if cmd == "sh" and args[-1] == "xenoid-ebpf-pin-state":
    script = args[1].replace("/sys/fs/bpf", shlex.quote(str(root / "sys/fs/bpf")))
    os.execv("/bin/sh", ["sh", "-c", script])
if cmd in {"test", "stat", "sha256sum"}:
    path = root / args[-1].lstrip("/")
    if cmd == "test":
        os.execv("/bin/sh", ["sh", "-c", 'test "$@"', "test", *args[:-1], str(path)])
    if cmd == "stat":
        info = path.stat()
        print(f"0:0:{stat.S_IMODE(info.st_mode):o}:{info.st_nlink}")
    else:
        print(hashlib.sha256(path.read_bytes()).hexdigest(), str(path))
    raise SystemExit(0)
if cmd.endswith("/current/xenoid-ebpf-loader") and args == ["unload"]:
    if not (root / "stuck-pins").exists():
        shutil.rmtree(root / "sys/fs/bpf/xenoid-shared")
    print(json.dumps({"ok": True, "loaded": False}))
    raise SystemExit(0)
raise SystemExit(1)
''', encoding="utf-8")
        transport.chmod(0o700)
        cap = engine_host / "run/xenoid/shared-protection-capabilities" / A
        cap.parent.mkdir(parents=True)
        cap.touch(mode=0o600)

        class MaintenanceHarness(Harness):
            _ebpf_transition = SharedProtectionManager._ebpf_transition

            def __init__(self) -> None:
                super().__init__("00000000-0000-4000-8000-000000000001")
                self.runtime.ebpf_action_command = lambda action: ["runtime/engine/load-ebpf.sh", "--local", action]
                self.runtime.docker_env = lambda: {
                    **os.environ,
                    "PATH": f"{fixture}{os.pathsep}{os.environ['PATH']}",
                    "TEST_ENGINE_ROOT": str(engine_host),
                }
                self.staged: Optional[Path] = None

            def _transition_read(self):
                return None

            def _transition_write(self, *args, **kwargs) -> None:
                pass

            def _run_script(self, command, **kwargs):
                action = command[-1]
                if action == "stage":
                    self.staged = pin_root / "xenoid-shared/transactions" / command[command.index("--transaction") + 1]
                    self.staged.mkdir()
                    (self.staged / "policy_identity").touch()
                    return {"ok": True}
                if action == "prove":
                    return {"ok": self.staged is not None and (self.staged / "policy_identity").is_file()}
                if action == "activate":
                    self.staged.rename(pin_root / "xenoid-shared/current")
                    return {"ok": True, "loaded": True, "digest": E}
                return super()._run_script(command, **kwargs)

        manager = MaintenanceHarness()
        with manager.runtime._shared_protection_engine_lock():
            (pin_root / "xenoid-shared/transactions").mkdir(parents=True)
            observed = manager._native_ebpf_status()
            assert observed["pinsAbsent"] is True and observed["loaded"] is False, observed
            required = manager._run_script(manager._ebpf_command("unload"))
            assert required.get("error") == "shared_protection_maintenance_required", required
            (engine_host / "docker-unavailable").touch()
            refused = manager._run_script(manager._ebpf_command("unload", maintenance=True))
            assert refused.get("error") == "shared_protection_ownership_ambiguous", refused
            (engine_host / "docker-unavailable").unlink()

            fresh = manager._ebpf_transition(E, F, active_count=0, previous=None)
            assert fresh == {"ok": True, "loaded": True, "digest": E}, fresh
            pin = pin_root / "xenoid-shared/current/policy_identity"
            orphan = manager._run_script(manager._ebpf_command("unload", maintenance=True))
            assert orphan.get("ok") is False and pin.exists(), orphan
            assert manager._ebpf_lkg_valid(None) is False

            loader = engine_host / "var/lib/xenoid/shared-protection/current/xenoid-ebpf-loader"
            loader.parent.mkdir(parents=True)
            loader.write_bytes(b"fixture current loader")
            loader.chmod(0o700)
            current_sha = hashlib.sha256(loader.read_bytes()).hexdigest()
            mismatch = manager._run_script(manager._ebpf_command("unload", artifact_sha256=F, maintenance=True))
            assert mismatch.get("error") == "shared_protection_artifact_invalid" and pin.exists(), mismatch
            command = manager._ebpf_command("unload", input_digest=E, artifact_sha256=current_sha, maintenance=True)
            (engine_host / "stuck-pins").touch()
            stuck = manager._run_script(command)
            assert stuck.get("error") == "shared_protection_unload_unverified" and pin.exists(), stuck
            (engine_host / "stuck-pins").unlink()
            unloaded = manager._run_script(command)
            assert unloaded.get("ok") is True and not pin.exists(), unloaded

def check_scope_registration_process_boundary() -> None:
    scope_harness = StatfsHarness(
        "00000000-0000-4000-8000-000000000010", 1010, "a" * 64, "net:[4026532500]"
    )
    captured_scripts: list[str] = []

    def fake_scope_shell(script: str, timeout: int = 30):
        captured_scripts.append(script)
        # Cross a real OS execve/argv boundary: embedded NUL bytes fail with ValueError
        # and invalid POSIX shell syntax fails with nonzero returncode.
        syntax = subprocess.run(
            ["/bin/sh", "-n", "-c", script],
            text=True,
            capture_output=True,
            check=False,
        )
        assert syntax.returncode == 0, syntax.stderr
        return SimpleNamespace(
            returncode=0,
            stdout='{"ok":true,"netnsCookie":4026532500,"cgroupPath":"/sys/fs/cgroup/docker/a"}\n',
            stderr="",
        )

    scope_harness.runtime._engine_host_shell = fake_scope_shell  # type: ignore[method-assign]
    nonce_val = "0123456789abcdef0123456789abcdef"
    scope_harness.runtime._runtime_scope_nonce = lambda: nonce_val
    with scope_harness.runtime._shared_protection_engine_lock():
        reg = scope_harness.register_runtime_scope_locked("a" * 64, release_pivot=True)
        reg_no_pivot = scope_harness.register_runtime_scope_locked("a" * 64, release_pivot=False)
    assert reg["ok"] is True and reg["netnsCookie"] == 4026532500 and reg["pivotReleased"] is True
    assert reg["runtimeEpochNonce"] == nonce_val
    assert reg_no_pivot["ok"] is True and reg_no_pivot["pivotReleased"] is False
    assert len(captured_scripts) == 2
    script = captured_scripts[0]
    assert "\x00" not in script
    assert b"\x00" not in script.encode("utf-8")
    assert r"tr '\0' '\n'" in script
    assert ".pivot_waiting" in script and ".scope_registered" in script
    assert "/sys/module/xenoid_kmod/parameters/runtime_scope" in script

    # Verify SSH shlex.join quoting also crosses OS argv with zero NUL bytes.
    joined = shlex.join(["sudo", "-n", "sh", "-c", script])
    assert "\x00" not in joined
    quoted_check = subprocess.run(
        ["/bin/sh", "-n", "-c", joined],
        text=True,
        capture_output=True,
        check=False,
    )
    assert quoted_check.returncode == 0, quoted_check.stderr

    # Execute the exact nonce-extraction line from the generated script on a
    # real NUL-delimited /proc/<pid>/cmdline fixture.
    nonce_line = next(line for line in script.splitlines() if line.startswith("nonce="))
    with tempfile.TemporaryDirectory(prefix="xenoid-scope-cmdline-") as tmpdir:
        cmdline = Path(tmpdir) / "cmdline"
        cmdline.write_bytes(
            b"/system/bin/init\x00androidboot.hardware=raven\x00"
            + f"xenoid.scope_nonce={nonce_val}\x00".encode("ascii")
        )
        patched = nonce_line.replace('"/proc/$pid/cmdline"', shlex.quote(str(cmdline)))
        good = subprocess.run(
            [
                "/bin/sh",
                "-c",
                f"set -eu; expected_nonce={nonce_val!r}; {patched}; [ \"$nonce\" = \"$expected_nonce\" ] || exit 7; printf '%s' \"$nonce\"",
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        assert good.returncode == 0 and good.stdout == nonce_val, (good.returncode, good.stdout, good.stderr)
        wrong = subprocess.run(
            [
                "/bin/sh",
                "-c",
                f"set -eu; expected_nonce={'f' * 32!r}; {patched}; [ \"$nonce\" = \"$expected_nonce\" ] || exit 7",
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        assert wrong.returncode == 7, wrong.returncode

    # Malformed nonce is rejected before running any engine shell command.
    scope_harness.runtime._runtime_scope_nonce = lambda: "not-hex; rm -rf /"
    with scope_harness.runtime._shared_protection_engine_lock():
        bad = scope_harness.register_runtime_scope_locked("a" * 64, release_pivot=True)
    assert bad == {"ok": False, "error": "shared_protection_scope_nonce_missing"}
    assert len(captured_scripts) == 2


def check_kmod_install_and_statfs_contracts() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-kmod-contract-") as directory:
        fixture = Path(directory)
        engine = fixture / "engine"
        cap = engine / "run/xenoid/shared-protection-capabilities" / A
        cap.parent.mkdir(parents=True)
        cap.touch(mode=0o600)
        for rel in (
            "var/lib/xenoid/shared-protection/staging/kmod",
            "var/lib/xenoid/shared-protection/build/kmod",
            "var/lib/xenoid/shared-protection/artifacts/kmod",
            "sys/fs/selinux",
        ):
            p = engine / rel
            p.mkdir(parents=True, exist_ok=True)
            p.chmod(0o755 if rel == "var/lib/xenoid" else 0o700)
        (engine / "var/lib/xenoid").chmod(0o755)
        (engine / "sys/fs/selinux/enforce").write_text("1\n", encoding="utf-8")
        (engine / "sys/fs/selinux/policyvers").write_text("33\n", encoding="utf-8")

        v1_digest = "7" * 64
        v2_old_digest = "6" * 64
        v2_digest = "8" * 64
        v1_build_id = "1" * 40
        v2_old_build_id = "3" * 40
        v2_build_id = "2" * 40
        v1_ko = engine / "var/lib/xenoid/shared-protection/artifacts/kmod" / v1_digest / "xenoid_kmod.ko"
        v2_old_ko = engine / "var/lib/xenoid/shared-protection/artifacts/kmod" / v2_old_digest / "xenoid_kmod.ko"
        v2_ko = engine / "var/lib/xenoid/shared-protection/artifacts/kmod" / v2_digest / "xenoid_kmod.ko"
        v1_ko.parent.mkdir(parents=True, mode=0o700)
        v2_old_ko.parent.mkdir(parents=True, mode=0o700)
        v2_ko.parent.mkdir(parents=True, mode=0o700)
        v1_ko.write_bytes(b"V1_KMOD_FIXTURE")
        v2_old_ko.write_bytes(b"V2_OLD_KMOD_FIXTURE")
        v2_ko.write_bytes(b"V2_KMOD_FIXTURE")
        v1_ko.chmod(0o600)
        v2_old_ko.chmod(0o600)
        v2_ko.chmod(0o600)
        v1_sha = hashlib.sha256(v1_ko.read_bytes()).hexdigest()
        v2_old_sha = hashlib.sha256(v2_old_ko.read_bytes()).hexdigest()
        v2_sha = hashlib.sha256(v2_ko.read_bytes()).hexdigest()
        state_file = fixture / "state.json"
        log_file = fixture / "insmod.log"

        def write_state(state: dict[str, Any]) -> None:
            state_file.write_text(json.dumps(state), encoding="utf-8")

        def read_log() -> list[dict[str, Any]]:
            if not log_file.exists():
                return []
            return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]

        transport = fixture / "setsid"
        transport.write_text(
            f"#!{sys.executable}\n"
            + r'''
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

root = Path(os.environ["TEST_ENGINE_ROOT"])
state_path = Path(os.environ["TEST_STATE_FILE"])
log_path = Path(os.environ["TEST_LOG_FILE"])
state = json.loads(state_path.read_text(encoding="utf-8"))

argv = sys.argv[1:]
# Strip setsid --wait sh -c <watchdog> xenoid-protection <cap> [sudo -n] ...
if "sudo" in argv:
    idx = argv.index("sudo")
    cmd, *args = argv[idx + 2 :]
else:
    idx = argv.index("xenoid-protection")
    cmd, *args = argv[idx + 2 :]

def map_path(p: str) -> Path:
    return root / p.lstrip("/")

def sync_sysfs() -> None:
    mod_dir = map_path("/sys/module/xenoid_kmod")
    if mod_dir.exists():
        shutil.rmtree(mod_dir)
    loaded = state.get("loaded")
    if not loaded:
        return
    params = mod_dir / "parameters"
    notes = mod_dir / "notes"
    params.mkdir(parents=True)
    notes.mkdir(parents=True)
    (params / "deployment_digest").write_text(loaded["deployment_digest"], encoding="utf-8")
    (params / "artifact_digest").write_text(loaded["artifact_digest"], encoding="utf-8")
    (params / "statfs_symbol").write_text(loaded["statfs_symbol"], encoding="utf-8")
    if loaded["mode"] == "v2":
        (params / "statfs_abi").write_text(loaded["statfs_abi"], encoding="utf-8")
        (params / "active_probes").write_text("security_netlink_send binder_transaction vfs_statfs", encoding="utf-8")
    (notes / ".note.gnu.build-id").write_bytes(b"\x00\x00\x00\x00" + bytes.fromhex(loaded["build_id"]))

sync_sysfs()

if cmd == "test":
    op = args[0]
    if op == "!":
        sub_op, target = args[1], map_path(args[2])
        ok = not (target.exists() if sub_op == "-e" else target.is_symlink() if sub_op == "-L" else target.is_dir() if sub_op == "-d" else False)
        raise SystemExit(0 if ok else 1)
    target = map_path(args[1])
    ok = (
        target.is_file() if op == "-f" else
        target.is_dir() if op == "-d" else
        target.exists() if op == "-e" else
        os.access(target, os.R_OK) if op == "-r" else
        False
    )
    raise SystemExit(0 if ok else 1)

if cmd == "stat":
    target = map_path(args[-1])
    info = target.stat()
    fmt = args[1]
    if fmt == "%u:%g:%a:%h":
        print(f"0:0:{stat.S_IMODE(info.st_mode):o}:{info.st_nlink}")
    else:
        print(f"0:0:{stat.S_IMODE(info.st_mode):o}")
    raise SystemExit(0)

if cmd == "sha256sum":
    target = map_path(args[-1])
    print(hashlib.sha256(target.read_bytes()).hexdigest(), args[-1])
    raise SystemExit(0)

if cmd == "cat":
    target = map_path(args[0])
    if not target.is_file():
        raise SystemExit(1)
    sys.stdout.write(target.read_text(encoding="utf-8"))
    raise SystemExit(0)

if cmd == "modinfo":
    target = map_path(args[0])
    raw = target.read_bytes()
    is_v2 = raw in {b"V2_KMOD_FIXTURE", b"V2_OLD_KMOD_FIXTURE"}
    if state.get("fail_modinfo") == ("v2" if is_v2 else "v1"):
        raise SystemExit(1)
    if is_v2:
        print("filename:       " + args[0])
        print("parm:           statfs_symbol:Resolved vfs_statfs implementation symbol (string)")
        print("parm:           statfs_abi:BTF-verified vfs_statfs argument and return layout (string)")
        print("parm:           active_probes:Actual attached kretprobe inventory (string)")
    else:
        print("filename:       " + args[0])
        print("parm:           statfs_symbol:Resolved vfs_statfs implementation symbol (string)")
    raise SystemExit(0)

if cmd == "rmmod":
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"op": "rmmod", "args": args}) + "\n")
    state["loaded"] = None
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sync_sysfs()
    raise SystemExit(0)

if cmd == "insmod":
    ko = map_path(args[0])
    raw = ko.read_bytes()
    is_v2 = raw in {b"V2_KMOD_FIXTURE", b"V2_OLD_KMOD_FIXTURE"}
    mode = "v2" if is_v2 else "v1"
    kv = {}
    for item in args[1:]:
        k, _, v = item.partition("=")
        kv[k] = v
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"op": "insmod", "mode": mode, "artifact": args[0], "args": args[1:]}) + "\n")
    # Real Linux load_module rejects undeclared parameters!
    if mode == "v1" and "statfs_abi" in kv:
        sys.stderr.write("insmod: ERROR: could not insert module: Unknown parameter statfs_abi\n")
        raise SystemExit(1)
    if mode == "v2" and "statfs_abi" not in kv:
        raise SystemExit(1)
    if state.get("fail_insmod_mode") == mode or state.get("fail_insmod_digest") == kv.get("deployment_digest"):
        raise SystemExit(1)
    build_id = (
        state["v2_old_build_id"]
        if raw == b"V2_OLD_KMOD_FIXTURE"
        else state["v2_build_id"]
        if raw == b"V2_KMOD_FIXTURE"
        else state["v1_build_id"]
    )
    if state.get("corrupt_loaded_build_id"):
        build_id = "9" * 40
    state["loaded"] = {
        "mode": mode,
        "deployment_digest": kv["deployment_digest"],
        "artifact_digest": kv["artifact_digest"],
        "statfs_symbol": kv["statfs_symbol"],
        "statfs_abi": kv.get("statfs_abi", ""),
        "build_id": build_id,
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sync_sysfs()
    raise SystemExit(0)

if cmd == "python3" and args == ["-"]:
    script = sys.stdin.read()
    kallsyms_file = root / "proc/kallsyms"
    kallsyms_file.parent.mkdir(parents=True, exist_ok=True)
    kallsyms_file.write_text(state["kallsyms"], encoding="utf-8")
    header_file = root / "lib/modules/fake/build/include/linux/fs.h"
    wrong_header_file = root / "lib/modules/fake/build/include/linux/statfs.h"
    if state.get("fs_header") is not None:
        header_file.parent.mkdir(parents=True, exist_ok=True)
        header_file.write_text(state["fs_header"], encoding="utf-8")
    elif header_file.exists():
        header_file.unlink()
    if state.get("wrong_statfs_header") is not None:
        wrong_header_file.parent.mkdir(parents=True, exist_ok=True)
        wrong_header_file.write_text(state["wrong_statfs_header"], encoding="utf-8")
    elif wrong_header_file.exists():
        wrong_header_file.unlink()
    fake_bin = root / "fake-bin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    bpftool = fake_bin / "bpftool"
    bpftool.write_text(
        f"#!{sys.executable}\nimport json, pathlib\n"
        f"print(json.loads(pathlib.Path({str(state_path)!r}).read_text())['btf'])\n",
        encoding="utf-8",
    )
    bpftool.chmod(0o700)
    patched = script.replace('"/proc/kallsyms"', repr(str(kallsyms_file)))
    patched = patched.replace(
        'f"/lib/modules/{os.uname().release}/build/include/linux/fs.h"',
        repr(str(header_file)),
    )
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"}
    proc = subprocess.run([sys.executable, "-c", patched], env=env, text=True, capture_output=True)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    raise SystemExit(proc.returncode)

if cmd == "sh" and args[0] == "-c":
    body = args[1]
    if "docker ps" in body:
        print("0")
        raise SystemExit(0)
    if "readelf -n" in body:
        match = re.search(r"readelf -n '([^']+)'", body)
        assert match
        raw = map_path(match.group(1)).read_bytes()
        print(
            state["v2_old_build_id"]
            if raw == b"V2_OLD_KMOD_FIXTURE"
            else state["v2_build_id"]
            if raw == b"V2_KMOD_FIXTURE"
            else state["v1_build_id"]
        )
        raise SystemExit(0)
    if "od -An -tx1 /sys/module/xenoid_kmod/notes/.note.gnu.build-id" in body:
        loaded = state.get("loaded")
        if loaded:
            print(loaded["build_id"])
        raise SystemExit(0)
    if "/proc/kallsyms" in body:
        kallsyms_file = root / "proc/kallsyms"
        kallsyms_file.parent.mkdir(parents=True, exist_ok=True)
        kallsyms_file.write_text(state["kallsyms"], encoding="utf-8")
        patched = body.replace("/proc/kallsyms", str(kallsyms_file))
        proc = subprocess.run(["/bin/sh", "-c", patched], text=True, capture_output=True)
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode)
    if "xenoid-protection-prepare" in args:
        raise SystemExit(0)
    if "cat /sys/module/xenoid_kmod/parameters/" in body:
        patched = body.replace("/sys/module/xenoid_kmod", str(map_path("/sys/module/xenoid_kmod")))
        proc = subprocess.run(["/bin/sh", "-c", patched], text=True, capture_output=True)
        sys.stdout.write(proc.stdout)
        raise SystemExit(proc.returncode)
raise SystemExit(1)
''',
            encoding="utf-8",
        )
        transport.chmod(0o700)

        btf_types = "\n".join(
            [
                "[1] INT 'int' size=4 bits_offset=0 nr_bits=32 encoding=SIGNED",
                "[2] STRUCT 'path' size=16 vlen=2",
                "[3] CONST '(anon)' type_id=2",
                "[4] PTR '(anon)' type_id=3",
                "[5] STRUCT 'vfsmount' size=32 vlen=3",
                "[6] PTR '(anon)' type_id=5",
                "[7] STRUCT 'dentry' size=64 vlen=4",
                "[8] PTR '(anon)' type_id=7",
                "[9] STRUCT 'kstatfs' size=120 vlen=12",
                "[10] PTR '(anon)' type_id=9",
                "[20] FUNC_PROTO '(anon)' ret_type_id=1 vlen=2",
                "\t'path' type_id=4",
                "\t'buf' type_id=10",
                "[21] FUNC_PROTO '(anon)' ret_type_id=0 vlen=2",
                "\t'mnt' type_id=6",
                "\t'buf' type_id=10",
                "[11] INT 'char' size=1 bits_offset=0 nr_bits=8 encoding=CHAR",
                "[12] CONST '(anon)' type_id=11",
                "[13] PTR '(anon)' type_id=12",
                "[22] FUNC_PROTO '(anon)' ret_type_id=1 vlen=2",
                "\t'dentry' type_id=8",
                "\t'buf' type_id=10",
                "[23] FUNC_PROTO '(anon)' ret_type_id=1 vlen=2",
                "\t'pathname' type_id=13",
                "\t'st' type_id=10",
                "[24] FUNC_PROTO '(anon)' ret_type_id=1 vlen=2",
                "\t'fd' type_id=1",
                "\t'st' type_id=10",
            ]
        )

        def run_build_kmod(*extra_args: str) -> tuple[int, dict[str, Any]]:
            if log_file.exists():
                log_file.unlink()
            env = {
                **os.environ,
                "PATH": f"{fixture}{os.pathsep}{os.environ['PATH']}",
                "XENOID_SHARED_PROTECTION_CAPABILITY": A,
                "TEST_ENGINE_ROOT": str(engine),
                "TEST_STATE_FILE": str(state_file),
                "TEST_LOG_FILE": str(log_file),
            }
            proc = subprocess.run(
                [str(ROOT / "scripts/build-kmod.sh"), "--local", *extra_args],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            return proc.returncode, SharedProtectionManager._last_json(proc.stdout)

        base_state = {
            "v1_build_id": v1_build_id,
            "v2_old_build_id": v2_old_build_id,
            "v2_build_id": v2_build_id,
            "loaded": None,
            "fail_insmod_mode": None,
            "fail_insmod_digest": None,
            "fail_modinfo": None,
            "corrupt_loaded_build_id": False,
            "fs_header": None,
            "wrong_statfs_header": None,
        }
        # 1) Split kernel with vfs_statfs.part.0 + vfs_statfs + statfs_by_dentry:
        #    must select verified IPA clone vfs_statfs.part.0 (vfsmount_void).
        #    If v2 insmod fails, rollback loads v1 WITHOUT statfs_abi and verifies exact v1!
        btf_clone = btf_types + "\n[30] FUNC 'vfs_statfs' type_id=20 linkage=global\n[31] FUNC 'vfs_statfs.part.0' type_id=21 linkage=static\n[32] FUNC 'statfs_by_dentry' type_id=22 linkage=global\n"
        kallsyms_clone = "ffff000000000001 t vfs_statfs.part.0\nffff000000000002 T vfs_statfs\nffff000000000003 T statfs_by_dentry\n"
        write_state({
            **base_state,
            "btf": btf_clone,
            "kallsyms": kallsyms_clone,
            "loaded": {
                "mode": "v1",
                "deployment_digest": v1_digest,
                "artifact_digest": v1_sha,
                "statfs_symbol": "vfs_statfs.part.0",
                "statfs_abi": "",
                "build_id": v1_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v1_digest,
            "--rollback-artifact-sha256", v1_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("reused") is False, (rc, res)
        ops = read_log()
        insmods = [entry for entry in ops if entry["op"] == "insmod"]
        assert len(insmods) == 1 and insmods[0]["mode"] == "v2", insmods
        assert "statfs_symbol=vfs_statfs.part.0" in insmods[0]["args"]
        assert "statfs_abi=vfsmount_void" in insmods[0]["args"]

        # 2) Direct restore of v1 ARTIFACT while v2 is loaded (the _restore_kmod path!):
        #    must NOT pass statfs_abi to v1 ARTIFACT and must verify exact restored v1.
        rc, res = run_build_kmod(
            "--input-digest", v1_digest,
            "--artifact-sha256", v1_sha,
            "--rollback-input-digest", v2_digest,
            "--rollback-artifact-sha256", v2_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("deploymentDigest") == v1_digest, (rc, res)
        assert res.get("artifactSha256") == v1_sha and res.get("buildId") == v1_build_id
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 1 and insmods[0]["mode"] == "v1", insmods
        assert "statfs_symbol=vfs_statfs.part.0" in insmods[0]["args"]
        assert all(not arg.startswith("statfs_abi=") for arg in insmods[0]["args"]), insmods[0]["args"]

        # Reusing already-loaded exact v1 skips insmod cleanly.
        rc, res = run_build_kmod(
            "--input-digest", v1_digest,
            "--artifact-sha256", v1_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("reused") is True, (rc, res)
        assert read_log() == []

        # 3) Failed v2 install rolls back cleanly to exact v1 without statfs_abi.
        write_state({
            **base_state,
            "btf": btf_clone,
            "kallsyms": kallsyms_clone,
            "fail_insmod_mode": "v2",
            "loaded": {
                "mode": "v1",
                "deployment_digest": v1_digest,
                "artifact_digest": v1_sha,
                "statfs_symbol": "vfs_statfs.part.0",
                "statfs_abi": "",
                "build_id": v1_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v1_digest,
            "--rollback-artifact-sha256", v1_sha,
            "--install",
        )
        assert rc != 0 and res == {
            "ok": False,
            "error": "shared_protection_kmod_replacement_failed",
            "rollbackVerified": True,
        }, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert [entry["mode"] for entry in insmods] == ["v2", "v1"], insmods
        assert all(not arg.startswith("statfs_abi=") for arg in insmods[1]["args"])

        # 4) Corrupt restored v1 build ID fails rollback verification!
        write_state({
            **base_state,
            "btf": btf_clone,
            "kallsyms": kallsyms_clone,
            "fail_insmod_mode": "v2",
            "corrupt_loaded_build_id": True,
            "loaded": {
                "mode": "v1",
                "deployment_digest": v1_digest,
                "artifact_digest": v1_sha,
                "statfs_symbol": "vfs_statfs.part.0",
                "statfs_abi": "",
                "build_id": v1_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v1_digest,
            "--rollback-artifact-sha256", v1_sha,
            "--install",
        )
        assert rc != 0 and res.get("error") == "shared_protection_rollback_unverified" and res.get("rollbackVerified") is False, (rc, res)

        # 5) Canonical vfs_statfs (no IPA clones) selects vfs_statfs path_int.
        btf_canon = btf_types + "\n[30] FUNC 'vfs_statfs' type_id=20 linkage=global\n[32] FUNC 'statfs_by_dentry' type_id=22 linkage=global\n"
        kallsyms_canon = "ffff000000000002 T vfs_statfs\nffff000000000003 T statfs_by_dentry\n"
        write_state({**base_state, "btf": btf_canon, "kallsyms": kallsyms_canon})
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert "statfs_symbol=vfs_statfs" in insmods[0]["args"]
        assert "statfs_abi=path_int" in insmods[0]["args"]

        # 6) statfs_by_dentry-only kernel MUST fail closed before rmmod/insmod!
        btf_dentry_only = btf_types + "\n[32] FUNC 'statfs_by_dentry' type_id=22 linkage=global\n"
        kallsyms_dentry_only = "ffff000000000003 T statfs_by_dentry\n"
        write_state({
            **base_state,
            "btf": btf_dentry_only,
            "kallsyms": kallsyms_dentry_only,
            "loaded": {
                "mode": "v1",
                "deployment_digest": v1_digest,
                "artifact_digest": v1_sha,
                "statfs_symbol": "vfs_statfs",
                "statfs_abi": "",
                "build_id": v1_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v1_digest,
            "--rollback-artifact-sha256", v1_sha,
            "--install",
        )
        assert rc != 0 and res == {"ok": False, "error": "shared_protection_access_hooks_unavailable"}, (rc, res)
        assert read_log() == []  # Existing module was NOT unloaded!

        # 7) Split kernel where vfs_statfs.part.0 exists in kallsyms but is missing from BTF
        #    (or has dentry* arg) MUST fail closed rather than hooking uncalled exported vfs_statfs.
        btf_unverified_clone = btf_types + "\n[30] FUNC 'vfs_statfs' type_id=20 linkage=global\n[31] FUNC 'vfs_statfs.part.0' type_id=22 linkage=static\n"
        write_state({**base_state, "btf": btf_unverified_clone, "kallsyms": kallsyms_clone})
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--install",
        )
        assert rc != 0 and res == {"ok": False, "error": "shared_protection_access_hooks_unavailable"}, (rc, res)
        assert read_log() == []

        # 8) modinfo failure fails closed rather than misclassifying v2 as v1.
        write_state({**base_state, "btf": btf_canon, "kallsyms": kallsyms_canon, "fail_modinfo": "v2"})
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--install",
        )
        assert rc != 0 and res == {"ok": False, "error": "shared_protection_artifact_invalid"}, (rc, res)

        # 9) Ubuntu 6.8 split-kernel scenario: kallsyms has T vfs_statfs + t vfs_statfs.part.0.isra.0
        #    + t statfs_by_dentry + T user_statfs + T fd_statfs, BTF omits vfs_statfs and its clone
        #    but directly verifies statfs_by_dentry + user_statfs + fd_statfs:
        #    must select BTF-verified `statfs_by_dentry dentry_wrapper_int` (never bypassed vfs_statfs
        #    or bare dentry_int).
        kallsyms_68 = (
            "ffff000000000001 t vfs_statfs.part.0.isra.0\n"
            "ffff000000000002 T vfs_statfs\n"
            "ffff000000000003 t statfs_by_dentry\n"
            "ffff000000000004 T user_statfs\n"
            "ffff000000000005 T fd_statfs\n"
        )
        btf_wrapper_68 = (
            btf_types
            + "\n[32] FUNC 'statfs_by_dentry' type_id=22 linkage=static"
            + "\n[33] FUNC 'user_statfs' type_id=23 linkage=global"
            + "\n[34] FUNC 'fd_statfs' type_id=24 linkage=global\n"
        )
        kallsyms_nonsplit_canon = "ffff000000000002 T vfs_statfs\n"
        valid_fs_header = "/* kernel include/linux/fs.h */\nextern int vfs_statfs(const struct path *, struct kstatfs *);\n"
        write_state({
            **base_state,
            "btf": btf_wrapper_68,
            "kallsyms": kallsyms_68,
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("reused") is False, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 1 and "statfs_symbol=statfs_by_dentry" in insmods[0]["args"], insmods
        assert "statfs_abi=dentry_wrapper_int" in insmods[0]["args"], insmods

        # 9b) Non-split kernel (no IPA clones) where BTF omits vfs_statfs and wrapper funcs,
        #     and matching include/linux/fs.h declares canonical vfs_statfs -> selects `vfs_statfs path_int`.
        write_state({
            **base_state,
            "btf": btf_dentry_only,
            "kallsyms": kallsyms_nonsplit_canon,
            "fs_header": valid_fs_header,
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("reused") is False, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 1 and "statfs_symbol=vfs_statfs" in insmods[0]["args"], insmods
        assert "statfs_abi=path_int" in insmods[0]["args"], insmods

        # 10) Header fallback and wrapper mode fail closed when IPA clone bypasses canonical vfs_statfs
        #     without BTF-verified wrapper funcs, include/linux/fs.h is absent (even if statfs.h has text),
        #     header has wrong/commented signature, vfs_statfs is non-global (`t`), or BTF contradicts.
        for label, extra in (
            ("split_without_wrappers", {"btf": btf_dentry_only, "kallsyms": kallsyms_68, "fs_header": valid_fs_header}),
            ("missing_fd_statfs_btf", {"btf": btf_types + "\n[32] FUNC 'statfs_by_dentry' type_id=22 linkage=static\n[33] FUNC 'user_statfs' type_id=23 linkage=global\n", "kallsyms": kallsyms_68, "fs_header": valid_fs_header}),
            ("missing_fs_header", {"btf": btf_dentry_only, "kallsyms": kallsyms_nonsplit_canon, "fs_header": None, "wrong_statfs_header": valid_fs_header}),
            ("wrong_sig", {"btf": btf_dentry_only, "kallsyms": kallsyms_nonsplit_canon, "fs_header": "extern int vfs_statfs(struct dentry *, struct kstatfs *);\n"}),
            ("commented_sig", {"btf": btf_dentry_only, "kallsyms": kallsyms_nonsplit_canon, "fs_header": "/* extern int vfs_statfs(const struct path *, struct kstatfs *); */\n"}),
            ("local_symbol_only", {"btf": btf_dentry_only, "kallsyms": "ffff000000000002 t vfs_statfs\n", "fs_header": valid_fs_header}),
            ("btf_contradiction", {"btf": btf_types + "\n[30] FUNC 'vfs_statfs' type_id=22 linkage=global\n", "kallsyms": kallsyms_nonsplit_canon, "fs_header": valid_fs_header}),
        ):
            write_state({**base_state, **extra})
            rc, res = run_build_kmod(
                "--input-digest", v2_digest,
                "--artifact-sha256", v2_sha,
                "--install",
            )
            assert rc != 0 and res == {"ok": False, "error": "shared_protection_access_hooks_unavailable"}, (label, rc, res)
            assert read_log() == [], label

        # 11) Old pre-flag v2 deployment (statfs_symbol=statfs_by_dentry, statfs_abi=dentry_int):
        #     a) MUST NOT be reused even when digest/sha/buildId match.
        write_state({
            **base_state,
            "btf": btf_wrapper_68,
            "kallsyms": kallsyms_68,
            "loaded": {
                "mode": "v2",
                "deployment_digest": v2_digest,
                "artifact_digest": v2_sha,
                "statfs_symbol": "statfs_by_dentry",
                "statfs_abi": "dentry_int",
                "build_id": v2_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v2_digest,
            "--rollback-artifact-sha256", v2_sha,
            "--install",
        )
        assert rc == 0 and res.get("ok") is True and res.get("reused") is False, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 1 and "statfs_symbol=statfs_by_dentry" in insmods[0]["args"] and "statfs_abi=dentry_wrapper_int" in insmods[0]["args"]

        #     b) Failed replacement over pre-flag v2 MUST NOT silently reclassify the old
        #        statfs_by_dentry/dentry_int deployment as a validated rollback!
        write_state({
            **base_state,
            "btf": btf_wrapper_68,
            "kallsyms": kallsyms_68,
            "fail_insmod_digest": v2_digest,
            "loaded": {
                "mode": "v2",
                "deployment_digest": v2_old_digest,
                "artifact_digest": v2_old_sha,
                "statfs_symbol": "statfs_by_dentry",
                "statfs_abi": "dentry_int",
                "build_id": v2_old_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v2_old_digest,
            "--rollback-artifact-sha256", v2_old_sha,
            "--install",
        )
        assert rc != 0 and res == {
            "ok": False,
            "error": "shared_protection_rollback_unverified",
            "rollbackVerified": False,
        }, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 1 and v2_digest in insmods[0]["artifact"], insmods

        #     c) Failed replacement over a validated post-flag v2 rollback DOES restore its exact prior ABI.
        write_state({
            **base_state,
            "btf": btf_clone,
            "kallsyms": kallsyms_clone,
            "fail_insmod_digest": v2_digest,
            "loaded": {
                "mode": "v2",
                "deployment_digest": v2_old_digest,
                "artifact_digest": v2_old_sha,
                "statfs_symbol": "vfs_statfs.part.0",
                "statfs_abi": "vfsmount_void",
                "build_id": v2_old_build_id,
            },
        })
        rc, res = run_build_kmod(
            "--input-digest", v2_digest,
            "--artifact-sha256", v2_sha,
            "--rollback-input-digest", v2_old_digest,
            "--rollback-artifact-sha256", v2_old_sha,
            "--install",
        )
        assert rc != 0 and res == {
            "ok": False,
            "error": "shared_protection_kmod_replacement_failed",
            "rollbackVerified": True,
        }, (rc, res)
        insmods = [entry for entry in read_log() if entry["op"] == "insmod"]
        assert len(insmods) == 2 and v2_old_digest in insmods[1]["artifact"], insmods
        assert "statfs_symbol=vfs_statfs.part.0" in insmods[1]["args"]
        assert "statfs_abi=vfsmount_void" in insmods[1]["args"]

        # 12) xenoid_kmod.c rejects bare dentry_int and compile-time checks vfs_statfs, user_statfs, and fd_statfs.
        kmod_src = (ROOT / "native/xenoid-kmod/xenoid_kmod.c").read_text(encoding="utf-8")
        assert '"dentry_int"' not in kmod_src and "statfs_dentry_abi" not in kmod_src
        assert '"dentry_wrapper_int"' in kmod_src
        assert 'strncmp(statfs_symbol, "vfs_statfs.", 11)' in kmod_src
        assert "BUILD_BUG_ON(!__builtin_types_compatible_p(" in kmod_src
        assert "typeof(vfs_statfs)" in kmod_src
        assert "typeof(user_statfs)" in kmod_src
        assert "typeof(fd_statfs)" in kmod_src
def check_transition_recovery_contracts() -> None:
    old_kmod_digest = "7" * 64
    old_ebpf_digest = "8" * 64
    old_kmod_sha = "9" * 64
    old_ebpf_sha = "4" * 64
    old_build_id = "5" * 40
    v2_build_id = "2" * 40
    v1_tags_dict = {
        "path": "1" * 16,
        "selinuxPermission": "2" * 16,
        "unameEntry": "3" * 16,
        "unameReturn": "4" * 16,
    }
    v2_tags_dict = {name: "3" * 16 for name in EBPF_LINKS}
    old_deployment = SharedProtectionManager._deployment_digest(
        A, B, old_kmod_digest, old_ebpf_digest, inventory=LEGACY_V1_INVENTORY, schema=LEGACY_V1_SCHEMA
    )
    v1_record = {
        "schema": LEGACY_V1_SCHEMA,
        "engineId": A,
        "kernelDigest": B,
        "expectedDigest": old_deployment,
        "currentDigest": old_deployment,
        "lastKnownGoodDigest": old_deployment,
        "inventory": LEGACY_V1_INVENTORY,
        "kmod": {"inputDigest": old_kmod_digest, "artifactSha256": old_kmod_sha, "buildId": old_build_id},
        "ebpf": {
            "inputDigest": old_ebpf_digest,
            "artifactSha256": old_ebpf_sha,
            "attachMode": "fmod_ret",
            "programTags": dict(v1_tags_dict),
        },
    }
    v1_kmod_live = {
        "ok": False,
        "legacyOk": True,
        "loaded": True,
        "digest": old_kmod_digest,
        "artifactSha256": old_kmod_sha,
        "buildId": old_build_id,
        "hasActiveProbes": False,
        "hasStatfsAbi": False,
        "probes": [],
    }
    v1_ebpf_live = {
        "ok": False,
        "legacyOk": True,
        "schema": LEGACY_V1_EBPF_SCHEMA,
        "loaded": True,
        "pinsAbsent": False,
        "digest": old_ebpf_digest,
        "artifactSha256": old_ebpf_sha,
        "attach": "fmod_ret",
        "programTags": dict(v1_tags_dict),
        "links": LEGACY_V1_INVENTORY["links"],
        "maps": LEGACY_V1_INVENTORY["maps"],
        "probes": ["linkInventory", "unprivilegedDeny"],
    }
    v2_kmod_live = {
        "ok": True,
        "legacyOk": False,
        "loaded": True,
        "digest": D,
        "artifactSha256": F,
        "buildId": v2_build_id,
        "hasActiveProbes": True,
        "hasStatfsAbi": True,
        "probes": list(KMOD_PROBES),
    }
    v2_ebpf_live = {
        "ok": True,
        "legacyOk": False,
        "schema": EBPF_SCHEMA,
        "loaded": True,
        "pinsAbsent": False,
        "digest": E,
        "artifactSha256": A,
        "attach": "lsm",
        "programTags": dict(v2_tags_dict),
        "links": list(EBPF_LINKS),
        "maps": list(EBPF_MAPS),
        "probes": list(EBPF_PROBES),
    }
    ebpf_unloaded = {
        "ok": False,
        "legacyOk": False,
        "schema": EBPF_SCHEMA,
        "loaded": False,
        "pinsAbsent": True,
        "digest": None,
        "artifactSha256": None,
        "attach": None,
        "programTags": None,
        "links": [],
        "maps": [],
        "probes": [],
    }

    def make_transition(phase: str, **overrides: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "schema": TRANSITION_SCHEMA,
            "phase": phase,
            "engineId": A,
            "kernelDigest": B,
            "oldSchema": LEGACY_V1_SCHEMA,
            "oldDigest": old_ebpf_digest,
            "oldArtifactSha256": old_ebpf_sha,
            "oldKmod": dict(v1_record["kmod"]),
            "oldEbpf": dict(v1_record["ebpf"]),
            "newDigest": E,
            "newArtifactSha256": A,
            "newKmod": {"inputDigest": D, "artifactSha256": F, "buildId": v2_build_id},
            "newEbpf": {"inputDigest": E, "artifactSha256": A},
        }
        rec.update(overrides)
        return rec

    v2_expected = SharedProtectionManager._deployment_digest(A, B, D, E)

    class RecoveryHarness(Harness):
        def __init__(self) -> None:
            super().__init__("00000000-0000-4000-8000-000000000001")
            self.record = None
            self.legacy_record = json.loads(json.dumps(v1_record))
            self.kmod = dict(v1_kmod_live)
            self.ebpf = dict(v1_ebpf_live)
            self.current_loader_sha = old_ebpf_sha
            self.valid_artifacts = {
                ("kmod", old_kmod_digest, old_kmod_sha),
                ("ebpf", old_ebpf_digest, old_ebpf_sha),
                ("kmod", D, F),
                ("ebpf", E, A),
            }
            self.events: list[str] = []
            self.runtime.build_kmod_command = lambda: ["build-kmod"]
            self.runtime.ebpf_action_command = lambda action: ["load-ebpf", action]

        def inputs(self) -> ProtectionInputs:
            return ProtectionInputs(A, B, D, E, v2_expected)

        def _observe(self, inputs: ProtectionInputs):
            current = None
            if self.kmod.get("ok") is True and self.ebpf.get("ok") is True:
                current = self._deployment_digest(
                    inputs.engine_id,
                    inputs.kernel_digest,
                    str(self.kmod["digest"]),
                    str(self.ebpf["digest"]),
                )
            return dict(self.kmod), dict(self.ebpf), current

        def _native_kmod_status(self, *, legacy: bool = False):
            st = dict(self.kmod)
            if legacy:
                st["ok"] = st.get("legacyOk") is True
            return st

        def _native_ebpf_status(self, *, legacy: bool = False):
            st = dict(self.ebpf)
            if legacy:
                st["ok"] = st.get("legacyOk") is True
            return st

        def _artifact_valid(self, component: str, input_digest: str, expected_sha: str) -> bool:
            return (component, input_digest, expected_sha) in self.valid_artifacts

        def _current_loader_valid(self, expected_sha: str) -> bool:
            return self.current_loader_sha == expected_sha

        def _record_valid_for(self, record, inputs, current_digest, attach_mode, kmod_sha, ebpf_sha, kmod_build_id, ebpf_tags) -> bool:
            return SharedProtectionManager._record_valid_for(
                self, record, inputs, current_digest, attach_mode, kmod_sha, ebpf_sha, kmod_build_id, ebpf_tags
            )

        def _write_record(self, inputs, artifacts, attach_mode, program_tags):
            self.events.append(f"write_record:{inputs.expected_digest[:8]}")
            self.record = {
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
                    "programTags": dict(program_tags),
                },
            }
            self.legacy_record = None
            self.transition = None

        def _install_kmod(self, inputs, artifacts, previous):
            self.events.append("install_kmod:v2")
            self.deployed = True
            self.kmod = dict(v2_kmod_live)
            return {"ok": True, "deploymentDigest": D, "artifactSha256": F, "buildId": v2_build_id}

        def _ebpf_transition(self, desired_input, desired_artifact_sha256, **kwargs):
            self.events.append("ebpf_transition:v2")
            self.deployed = True
            self.ebpf = dict(v2_ebpf_live)
            self.current_loader_sha = A
            return {"ok": True}

        def _run_script(self, command, **kwargs):
            if command[0] == "build-kmod" and "--install" in command:
                digest = command[command.index("--input-digest") + 1]
                sha = command[command.index("--artifact-sha256") + 1]
                if digest == old_kmod_digest and sha == old_kmod_sha:
                    self.events.append("restore_kmod:v1")
                    self.kmod = dict(v1_kmod_live)
                    return {"ok": True, "deploymentDigest": old_kmod_digest, "artifactSha256": old_kmod_sha, "buildId": old_build_id}
                return {"ok": False, "error": "unexpected_kmod"}
            if command[0] == "load-ebpf":
                action = command[-1]
                self.events.append(f"ebpf:{action}")
                if action == "unload":
                    self.ebpf = dict(ebpf_unloaded)
                    return {"ok": True, "loaded": False}
                if action == "activate":
                    digest = command[command.index("--input-digest") + 1]
                    if digest == old_ebpf_digest:
                        self.ebpf = dict(v1_ebpf_live)
                        self.current_loader_sha = old_ebpf_sha
                    return {"ok": True}
                return {"ok": True}
            return {"ok": False}

    # A) Interrupted AFTER candidate accepted and BEFORE v2.json publish (v1.json still on disk!):
    #    must finish publication of verified candidate without rejecting or reloading.
    acc = RecoveryHarness()
    acc.kmod = dict(v2_kmod_live)
    acc.ebpf = dict(v2_ebpf_live)
    acc.current_loader_sha = A
    acc.transition = make_transition("accepted")
    res = acc.ensure(v2_expected)
    assert res["ok"] is True and res["reused"] is False and res["currentDigest"] == v2_expected, res
    assert acc.record is not None and acc.record["schema"] == SCHEMA
    assert acc.legacy_record is None and acc.transition is None
    assert acc.built is False and acc.deployed is False
    assert acc.events == [f"write_record:{v2_expected[:8]}"], acc.events
    # B) Interrupted right after activate while phase is still candidate-loaded:
    #    both live components + artifacts + loader are verified -> finishes v2.json publication.
    post_act = RecoveryHarness()
    post_act.kmod = dict(v2_kmod_live)
    post_act.ebpf = dict(v2_ebpf_live)
    post_act.current_loader_sha = A
    post_act.transition = make_transition("candidate-loaded", transaction="a" * 32)
    res = post_act.ensure(v2_expected)
    assert res["ok"] is True and post_act.record is not None and post_act.legacy_record is None and post_act.transition is None

    # C) Interrupted mid-transition (old-unloaded: v2 kmod + unloaded eBPF while v1.json remains):
    #    restores full verified v1 pair first, clears transition, then cleanly deploys v2.
    mid = RecoveryHarness()
    mid.kmod = dict(v2_kmod_live)
    mid.ebpf = dict(ebpf_unloaded)
    mid.current_loader_sha = old_ebpf_sha
    mid.transition = make_transition("old-unloaded")
    res = mid.ensure(v2_expected)
    assert res["ok"] is True and mid.record is not None and mid.legacy_record is None and mid.transition is None, res
    assert "restore_kmod:v1" in mid.events and "ebpf:activate" in mid.events, mid.events
    assert mid.events.index("restore_kmod:v1") < mid.events.index("install_kmod:v2"), mid.events

    # C2) Interrupted mid-transition with active runtime refuses maintenance without mutating.
    mid_active = RecoveryHarness()
    mid_active.inventory = RuntimeInventory(1, False, A, 1)
    mid_active.kmod = dict(v2_kmod_live)
    mid_active.ebpf = dict(ebpf_unloaded)
    mid_active.transition = make_transition("old-unloaded")
    res = mid_active.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_reload_requires_maintenance", res
    assert mid_active.events == []

    # D) Interrupted during rollback (v2 kmod + v1 ebpf): finishes restoring full verified v1 pair,
    #    clears transition, returns rollback error, and a subsequent ensure() upgrades cleanly.
    rb = RecoveryHarness()
    rb.kmod = dict(v2_kmod_live)
    rb.ebpf = dict(v1_ebpf_live)
    rb.current_loader_sha = old_ebpf_sha
    rb.transition = make_transition("rolling-back", errorCode="shared_protection_ebpf_replacement_failed")
    res = rb.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_ebpf_replacement_failed", res
    assert res.get("rollbackVerified") is True
    assert rb.kmod["digest"] == old_kmod_digest and rb.ebpf["digest"] == old_ebpf_digest
    assert rb.transition is None and rb.legacy_record is not None and rb.record is None
    assert rb.events == ["restore_kmod:v1"], rb.events
    res2 = rb.ensure(v2_expected)
    assert res2["ok"] is True and rb.record is not None and rb.legacy_record is None, res2

    # D2) Loader-emitted ebpf_* error codes preserve exact rollback error without state conflict,
    #     while malformed errorCode values still fail closed.
    rb_ebpf = RecoveryHarness()
    rb_ebpf.kmod = dict(v2_kmod_live)
    rb_ebpf.ebpf = dict(v1_ebpf_live)
    rb_ebpf.current_loader_sha = old_ebpf_sha
    rb_ebpf.transition = make_transition("rolling-back", errorCode="ebpf_deny_proof_failed")
    res_ebpf = rb_ebpf.ensure(v2_expected)
    assert res_ebpf["ok"] is False and res_ebpf["error"] == "ebpf_deny_proof_failed", res_ebpf
    assert res_ebpf.get("rollbackVerified") is True
    try:
        SharedProtectionManager._validate_transition_record(
            make_transition("rolling-back", errorCode="unexpected_error")
        )
    except SharedProtectionError as exc:
        assert str(exc) == "shared_protection_state_conflict", exc
    else:
        raise AssertionError("malformed transition errorCode must fail closed")
    # E) Accepted candidate for older inputs != current inputs: publishes verified candidate first,
    #    then enforces maintenance gate for the newer inputs instead of rejecting or leaving v1.
    alt_kmod_digest = "b" * 64
    alt_ebpf_digest = "c" * 64
    alt_kmod_sha = "d" * 64
    alt_ebpf_sha = "e" * 64
    alt_build_id = "6" * 40
    alt_dep = SharedProtectionManager._deployment_digest(A, B, alt_kmod_digest, alt_ebpf_digest)
    stale_acc = RecoveryHarness()
    stale_acc.inventory = RuntimeInventory(1, False, A, 1)
    stale_acc.valid_artifacts.update({
        ("kmod", alt_kmod_digest, alt_kmod_sha),
        ("ebpf", alt_ebpf_digest, alt_ebpf_sha),
    })
    stale_acc.kmod = {**v2_kmod_live, "digest": alt_kmod_digest, "artifactSha256": alt_kmod_sha, "buildId": alt_build_id}
    stale_acc.ebpf = {**v2_ebpf_live, "digest": alt_ebpf_digest, "artifactSha256": alt_ebpf_sha}
    stale_acc.current_loader_sha = alt_ebpf_sha
    stale_acc.transition = make_transition(
        "accepted",
        newDigest=alt_ebpf_digest,
        newArtifactSha256=alt_ebpf_sha,
        newKmod={"inputDigest": alt_kmod_digest, "artifactSha256": alt_kmod_sha, "buildId": alt_build_id},
        newEbpf={"inputDigest": alt_ebpf_digest, "artifactSha256": alt_ebpf_sha},
    )
    res = stale_acc.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_reload_requires_maintenance", res
    assert stale_acc.record is not None and stale_acc.record["currentDigest"] == alt_dep
    assert stale_acc.legacy_record is None and stale_acc.transition is None

    # F) Third states & mismatched identities MUST fail closed without mutating.
    for label, setup in (
        ("third_kmod_digest", lambda h: h.kmod.update(digest="0" * 64)),
        ("third_ebpf_digest", lambda h: h.ebpf.update(digest="0" * 64)),
        ("stuck_pins", lambda h: h.ebpf.update(ok=False, legacyOk=False, loaded=False, pinsAbsent=False)),
        ("wrong_engine", lambda h: h.transition.update(engineId="0" * 64)),
        ("old_kmod_mismatch", lambda h: h.transition["oldKmod"].update(buildId="0" * 40)),
        ("accepted_missing_ebpf", lambda h: h.ebpf.update(ebpf_unloaded)),
    ):
        bad = RecoveryHarness()
        bad.kmod = dict(v2_kmod_live)
        bad.ebpf = dict(v2_ebpf_live)
        bad.current_loader_sha = A
        bad.transition = make_transition("accepted")
        setup(bad)
        res = bad.ensure(v2_expected)
        assert res["ok"] is False and res["error"] == "shared_protection_state_conflict", (label, res)
        assert bad.events == [], (label, bad.events)

    # Untracked v2 kmod with v1.json and NO transition record MUST still fail closed.
    untracked = RecoveryHarness()
    untracked.kmod = dict(v2_kmod_live)
    untracked.ebpf = dict(v1_ebpf_live)
    untracked.transition = None
    res = untracked.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_rollback_unverified", res

    # G) _restore_kmod rejects wrong buildId or non-v1 live sysfs markers.
    bad_restore = RecoveryHarness()
    bad_restore._run_script = lambda cmd, **kw: {  # type: ignore[method-assign]
        "ok": True,
        "deploymentDigest": old_kmod_digest,
        "artifactSha256": old_kmod_sha,
        "buildId": "9" * 40,
    }
    assert bad_restore._restore_kmod(v1_record) is False
    bad_live = RecoveryHarness()
    bad_live._run_script = lambda cmd, **kw: {  # type: ignore[method-assign]
        "ok": True,
        "deploymentDigest": old_kmod_digest,
        "artifactSha256": old_kmod_sha,
        "buildId": old_build_id,
    }
    bad_live.kmod = {**v1_kmod_live, "legacyOk": False, "hasStatfsAbi": True}
    assert bad_live._restore_kmod(v1_record) is False

    # H) Pre-mutation kmod error (e.g. unsupported kernel statfs_by_dentry) preserves error
    #    and clears transition when v1 kmod was untouched.
    unsup = RecoveryHarness()
    unsup._install_kmod = lambda inputs, artifacts, previous: {  # type: ignore[method-assign]
        "ok": False,
        "error": "shared_protection_access_hooks_unavailable",
    }
    res = unsup.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_access_hooks_unavailable", res
    assert unsup.transition is None

    # I) Historical accepted transition-v2.json compatibility path (real byte-level _transition_read
    #    plus full published-v2 reuse, replacement, and fail-closed mismatch enforcement).
    hist_accepted = {
        "schema": TRANSITION_SCHEMA,
        "phase": "accepted",
        "oldDigest": None,
        "oldArtifactSha256": None,
        "newDigest": E,
        "newArtifactSha256": A,
    }
    reader = Harness("00000000-0000-4000-8000-000000000001")
    reader._transition_read = SharedProtectionManager._transition_read.__get__(reader, SharedProtectionManager)  # type: ignore[method-assign]
    for suffix in (b"", b"\n"):
        raw_bytes = SharedProtectionManager._canonical(hist_accepted) + suffix
        encoded = base64.b64encode(raw_bytes).decode("ascii")
        reader.runtime._engine_host_shell = lambda script, timeout=15, enc=encoded: SimpleNamespace(  # type: ignore[method-assign]
            returncode=0, stdout=f"PRESENT\n{enc}\n", stderr=""
        )
        parsed = reader._transition_read()
        assert parsed == hist_accepted, (suffix, parsed)

    # Real _transition_read rejects historical in-flight phases, rolledBack, extra keys,
    # half-null old fields, non-canonical JSON, and partial new-format transitions.
    for bad_payload in (
        SharedProtectionManager._canonical({**hist_accepted, "phase": "old-unloaded"}),
        SharedProtectionManager._canonical({**hist_accepted, "phase": "prepared"}),
        SharedProtectionManager._canonical({**hist_accepted, "phase": "candidate-loaded"}),
        SharedProtectionManager._canonical({**hist_accepted, "phase": "rolling-back"}),
        SharedProtectionManager._canonical({**hist_accepted, "rolledBack": True}),
        SharedProtectionManager._canonical({**hist_accepted, "extra": "x"}),
        SharedProtectionManager._canonical({**hist_accepted, "oldDigest": old_ebpf_digest}),
        SharedProtectionManager._canonical({**hist_accepted, "engineId": A}) + b"\n",
        json.dumps(hist_accepted, indent=2).encode("ascii"),
    ):
        encoded = base64.b64encode(bad_payload).decode("ascii")
        reader.runtime._engine_host_shell = lambda script, timeout=15, enc=encoded: SimpleNamespace(  # type: ignore[method-assign]
            returncode=0, stdout=f"PRESENT\n{enc}\n", stderr=""
        )
        try:
            reader._transition_read()
        except SharedProtectionError as exc:
            assert exc.code == "shared_protection_state_conflict", (bad_payload, exc.code)
        else:
            raise AssertionError(f"accepted invalid historical transition {bad_payload!r}")

    # Valid published v2 + matching live kmod/eBPF + valid artifacts + current loader +
    # matching historical accepted transition marker -> clears marker and reuses v2 cleanly.
    hist_reuse = RecoveryHarness()
    hist_reuse.record = valid_record()
    hist_reuse.legacy_record = None
    hist_reuse.kmod = dict(v2_kmod_live)
    hist_reuse.ebpf = dict(v2_ebpf_live)
    hist_reuse.current_loader_sha = A
    hist_reuse.transition = dict(hist_accepted)
    removed_markers: list[bool] = []
    orig_remove = hist_reuse._transition_remove
    def track_remove(*, remove_legacy: bool = False) -> None:
        removed_markers.append(remove_legacy)
        orig_remove(remove_legacy=remove_legacy)
    hist_reuse._transition_remove = track_remove  # type: ignore[method-assign]
    res = hist_reuse.ensure(v2_expected)
    assert res["ok"] is True and res["reused"] is True and res["currentDigest"] == v2_expected, res
    assert hist_reuse.transition is None and removed_markers == [False], removed_markers
    assert hist_reuse.built is False and hist_reuse.deployed is False and hist_reuse.events == []

    # Valid published v2 with matching historical accepted marker when newer inputs require
    # replacement -> clears old marker and proceeds with ordinary replacement.
    prior_kmod_digest = "3" * 64
    prior_ebpf_digest = "4" * 64
    prior_kmod_sha = "5" * 64
    prior_ebpf_sha = "6" * 64
    prior_build_id = "7" * 40
    prior_dep = SharedProtectionManager._deployment_digest(A, B, prior_kmod_digest, prior_ebpf_digest)
    prior_v2_record = {
        "schema": SCHEMA,
        "engineId": A,
        "kernelDigest": B,
        "expectedDigest": prior_dep,
        "currentDigest": prior_dep,
        "lastKnownGoodDigest": prior_dep,
        "inventory": {
            "modules": list(KMOD_MODULES),
            "links": list(EBPF_LINKS),
            "maps": list(EBPF_MAPS),
            "probes": [*KMOD_PROBES, *EBPF_PROBES],
        },
        "kmod": {"inputDigest": prior_kmod_digest, "artifactSha256": prior_kmod_sha, "buildId": prior_build_id},
        "ebpf": {
            "inputDigest": prior_ebpf_digest,
            "artifactSha256": prior_ebpf_sha,
            "attachMode": "lsm",
            "programTags": dict(v2_tags_dict),
        },
    }
    hist_replace = RecoveryHarness()
    hist_replace.record = json.loads(json.dumps(prior_v2_record))
    hist_replace.legacy_record = None
    hist_replace.valid_artifacts.update({
        ("kmod", prior_kmod_digest, prior_kmod_sha),
        ("ebpf", prior_ebpf_digest, prior_ebpf_sha),
    })
    hist_replace.kmod = {
        **v2_kmod_live,
        "digest": prior_kmod_digest,
        "artifactSha256": prior_kmod_sha,
        "buildId": prior_build_id,
    }
    hist_replace.ebpf = {
        **v2_ebpf_live,
        "digest": prior_ebpf_digest,
        "artifactSha256": prior_ebpf_sha,
    }
    hist_replace.current_loader_sha = prior_ebpf_sha
    hist_replace.transition = {
        "schema": TRANSITION_SCHEMA,
        "phase": "accepted",
        "oldDigest": old_ebpf_digest,
        "oldArtifactSha256": old_ebpf_sha,
        "newDigest": prior_ebpf_digest,
        "newArtifactSha256": prior_ebpf_sha,
    }
    res = hist_replace.ensure(v2_expected)
    assert res["ok"] is True and res["reused"] is False and res["currentDigest"] == v2_expected, res
    assert hist_replace.built is True and hist_replace.deployed is True
    assert hist_replace.record is not None and hist_replace.record["currentDigest"] == v2_expected
    assert hist_replace.transition is None

    # Fail-closed checks: ANY mismatch or non-accepted/new-format transition MUST fail
    # shared_protection_state_conflict and NEVER remove transition-v2.json!
    for label, mutate in (
        ("newDigest_mismatch", lambda h: h.transition.update(newDigest="0" * 64)),
        ("newArtifactSha256_mismatch", lambda h: h.transition.update(newArtifactSha256="0" * 64)),
        ("missing_v2_record", lambda h: setattr(h, "record", None)),
        ("only_v1_record", lambda h: (setattr(h, "record", None), setattr(h, "legacy_record", json.loads(json.dumps(v1_record))))),
        ("live_kmod_mismatch", lambda h: h.kmod.update(buildId="9" * 40)),
        ("live_kmod_unloaded", lambda h: h.kmod.update(ok=False, loaded=False, digest=None)),
        ("live_ebpf_mismatch", lambda h: h.ebpf.update(digest="0" * 64)),
        ("live_ebpf_unloaded", lambda h: h.ebpf.update(ebpf_unloaded)),
        ("invalid_kmod_artifact", lambda h: h.valid_artifacts.discard(("kmod", D, F))),
        ("invalid_ebpf_artifact", lambda h: h.valid_artifacts.discard(("ebpf", E, A))),
        ("invalid_current_loader", lambda h: setattr(h, "current_loader_sha", "0" * 64)),
        ("record_engine_mismatch", lambda h: h.record.update(engineId="0" * 64)),
        ("in_flight_historical", lambda h: h.transition.update(phase="old-unloaded")),
        ("corrupt_new_format", lambda h: h.transition.update(engineId=A)),
    ):
        bad_hist = RecoveryHarness()
        bad_hist.record = valid_record()
        bad_hist.legacy_record = None
        bad_hist.kmod = dict(v2_kmod_live)
        bad_hist.ebpf = dict(v2_ebpf_live)
        bad_hist.current_loader_sha = A
        bad_hist.transition = dict(hist_accepted)
        removed = False
        def forbid_remove(*, remove_legacy: bool = False) -> None:
            nonlocal removed
            removed = True
        bad_hist._transition_remove = forbid_remove  # type: ignore[method-assign]
        mutate(bad_hist)
        res = bad_hist.ensure(v2_expected)
        assert res["ok"] is False and res["error"] == "shared_protection_state_conflict", (label, res)
        assert removed is False and bad_hist.transition is not None, (label, removed, bad_hist.transition)
        assert bad_hist.built is False and bad_hist.deployed is False and bad_hist.events == [], (label, bad_hist.events)

    # J) _native_kmod_status rejects pre-flag statfs_by_dentry/dentry_int as not ready,
    #    while ensure() can upgrade off it cleanly and refuses to roll back to it on failure.
    status_mgr = Harness("00000000-0000-4000-8000-000000000001")
    status_mgr._native_kmod_status = SharedProtectionManager._native_kmod_status.__get__(status_mgr, SharedProtectionManager)  # type: ignore[method-assign]
    status_mgr.runtime._engine_host_shell = lambda script, timeout=30: SimpleNamespace(  # type: ignore[method-assign]
        returncode=0,
        stdout=json.dumps({
            "ok": True,
            "loaded": True,
            "digest": D,
            "artifactSha256": F,
            "buildId": v2_build_id,
            "hasActiveProbes": True,
            "hasStatfsAbi": True,
            "statfsSymbol": "statfs_by_dentry",
            "statfsAbi": "dentry_int",
            "probes": list(KMOD_PROBES),
        }) + "\n",
        stderr="",
    )
    preflag_st = status_mgr._native_kmod_status()
    assert preflag_st["ok"] is False and preflag_st["statfsSymbol"] == "statfs_by_dentry" and preflag_st["statfsAbi"] == "dentry_int", preflag_st
    status_mgr.runtime._engine_host_shell = lambda script, timeout=30: SimpleNamespace(  # type: ignore[method-assign]
        returncode=0,
        stdout=json.dumps({
            "ok": True,
            "loaded": True,
            "digest": D,
            "artifactSha256": F,
            "buildId": v2_build_id,
            "hasActiveProbes": True,
            "hasStatfsAbi": True,
            "statfsSymbol": "vfs_statfs",
            "statfsAbi": "path_int",
            "probes": list(KMOD_PROBES),
        }) + "\n",
        stderr="",
    )
    postflag_st = status_mgr._native_kmod_status()
    assert postflag_st["ok"] is True and postflag_st["statfsSymbol"] == "vfs_statfs" and postflag_st["statfsAbi"] == "path_int", postflag_st
    status_mgr.runtime._engine_host_shell = lambda script, timeout=30: SimpleNamespace(  # type: ignore[method-assign]
        returncode=0,
        stdout=json.dumps({
            "ok": True,
            "loaded": True,
            "digest": D,
            "artifactSha256": F,
            "buildId": v2_build_id,
            "hasActiveProbes": True,
            "hasStatfsAbi": True,
            "statfsSymbol": "statfs_by_dentry",
            "statfsAbi": "dentry_wrapper_int",
            "probes": list(KMOD_PROBES),
        }) + "\n",
        stderr="",
    )
    wrapper_st = status_mgr._native_kmod_status()
    assert wrapper_st["ok"] is True and wrapper_st["statfsSymbol"] == "statfs_by_dentry" and wrapper_st["statfsAbi"] == "dentry_wrapper_int", wrapper_st

    preflag_upgrade = RecoveryHarness()
    preflag_upgrade.record = json.loads(json.dumps(prior_v2_record))
    preflag_upgrade.legacy_record = None
    preflag_upgrade.valid_artifacts.update({
        ("kmod", prior_kmod_digest, prior_kmod_sha),
        ("ebpf", prior_ebpf_digest, prior_ebpf_sha),
    })
    preflag_upgrade.kmod = {
        **v2_kmod_live,
        "ok": False,
        "digest": prior_kmod_digest,
        "artifactSha256": prior_kmod_sha,
        "buildId": prior_build_id,
        "statfsSymbol": "statfs_by_dentry",
        "statfsAbi": "dentry_int",
    }
    preflag_upgrade.ebpf = {
        **v2_ebpf_live,
        "digest": prior_ebpf_digest,
        "artifactSha256": prior_ebpf_sha,
    }
    preflag_upgrade.current_loader_sha = prior_ebpf_sha
    res = preflag_upgrade.ensure(v2_expected)
    assert res["ok"] is True and res["reused"] is False and res["currentDigest"] == v2_expected, res
    assert preflag_upgrade.record is not None and preflag_upgrade.record["currentDigest"] == v2_expected

    # If eBPF replacement fails after upgrading kmod off a pre-flag dentry_int deployment,
    # ensure() MUST fail closed shared_protection_rollback_unverified without calling _restore_kmod.
    preflag_fail = RecoveryHarness()
    preflag_fail.record = json.loads(json.dumps(prior_v2_record))
    preflag_fail.legacy_record = None
    preflag_fail.valid_artifacts.update({
        ("kmod", prior_kmod_digest, prior_kmod_sha),
        ("ebpf", prior_ebpf_digest, prior_ebpf_sha),
    })
    preflag_fail.kmod = {
        **v2_kmod_live,
        "ok": False,
        "digest": prior_kmod_digest,
        "artifactSha256": prior_kmod_sha,
        "buildId": prior_build_id,
        "statfsSymbol": "statfs_by_dentry",
        "statfsAbi": "dentry_int",
    }
    preflag_fail.ebpf = {
        **v2_ebpf_live,
        "digest": prior_ebpf_digest,
        "artifactSha256": prior_ebpf_sha,
    }
    preflag_fail.current_loader_sha = prior_ebpf_sha
    preflag_fail._ebpf_transition = lambda *a, **kw: {  # type: ignore[method-assign]
        "ok": False,
        "error": "shared_protection_ebpf_replacement_failed",
        "rollbackVerified": True,
    }
    restore_called = False
    def forbid_kmod_restore(*a, **kw):
        nonlocal restore_called
        restore_called = True
        return True
    preflag_fail._restore_kmod = forbid_kmod_restore  # type: ignore[method-assign]
    res = preflag_fail.ensure(v2_expected)
    assert res["ok"] is False and res["error"] == "shared_protection_rollback_unverified", res
    assert restore_called is False


def check_preflight_privileged_transport_contracts() -> None:
    required_hooks = (
        "bpf_lsm_file_open",
        "bpf_lsm_inode_getattr",
        "bpf_lsm_inode_permission",
        "bpf_lsm_inode_readlink",
        "bpf_lsm_socket_create",
        "bpf_lsm_ptrace_access_check",
        "bpf_lsm_path_unlink",
        "bpf_lsm_path_rmdir",
        "bpf_lsm_path_rename",
    )
    with tempfile.TemporaryDirectory(prefix="xenoid-preflight-contract-") as directory:
        root = Path(directory)
        from xenoid.config import initialize_instance

        project = root / "project"
        (project / "src/xenoid").mkdir(parents=True)
        home = root / "home"
        reg_dir = home / ".xenoid"
        reg_dir.mkdir(parents=True)
        initialize_instance(
            "testinst",
            project_root=project,
            state_home=reg_dir,
            overrides={
                "backend": "linux-docker",
                "docker_context": "remote-test",
            },
        )
        fake_bin = root / "bin"
        fake_bin.mkdir()
        remote_sys = root / "remote-sys"
        (remote_sys / "dev/binderfs").mkdir(parents=True)
        (remote_sys / "dev/binderfs/binder-control").touch()
        (remote_sys / "sys/kernel/btf").mkdir(parents=True)
        (remote_sys / "sys/kernel/btf/vmlinux").write_text("btf", encoding="utf-8")
        (remote_sys / "sys/kernel/security").mkdir(parents=True)
        (remote_sys / "sys/kernel/security/lsm").write_text("lockdown,capability,apparmor,bpf\n", encoding="utf-8")
        (remote_sys / "proc/self").mkdir(parents=True)
        (remote_sys / "proc/self/status").write_text("CapEff:\t000001ffffffffff\n", encoding="utf-8")

        remote_bin = root / "remote-bin"
        remote_bin.mkdir()
        ssh_log = root / "ssh-calls.jsonl"
        scenario_file = root / "scenario.json"

        (fake_bin / "adb").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (fake_bin / "adb").chmod(0o700)
        (fake_bin / "docker").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  *"context inspect"*) printf "ssh://testuser@127.0.0.1:2222\\n" ;;\n'
            '  *"buildx version"*) printf "github.com/docker/buildx v0.18.0\\n" ;;\n'
            '  *"info"*) printf "Server Version: 27.0\\nOSType: linux\\n" ;;\n'
            '  *) exit 0 ;;\n'
            'esac\n',
            encoding="utf-8",
        )
        (fake_bin / "docker").chmod(0o700)

        # Fake remote tools: id (always non-root unless FAKE_PRIVILEGED=1), sudo, uname, bpftool.
        (remote_bin / "id").write_text(
            "#!/bin/sh\n"
            'if [ "${FAKE_PRIVILEGED:-0}" = 1 ]; then echo 0; else echo 1000; fi\n',
            encoding="utf-8",
        )
        (remote_bin / "id").chmod(0o700)
        (remote_bin / "uname").write_text("#!/bin/sh\necho aarch64\n", encoding="utf-8")
        (remote_bin / "uname").chmod(0o700)
        (remote_bin / "sudo").write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, subprocess, sys\n"
            "sc = json.loads(pathlib.Path(os.environ['TEST_SCENARIO']).read_text())\n"
            "args = sys.argv[1:]\n"
            "if args and args[0] == '-n': args = args[1:]\n"
            "if not sc.get('sudo_allowed', True):\n"
            "    sys.stderr.write('sudo: a password is required\\n')\n"
            "    raise SystemExit(1)\n"
            "env = {**os.environ, 'FAKE_PRIVILEGED': '1'}\n"
            "if sc.get('no_bpftool'):\n"
            "    env['FAKE_NO_BPFTOOL'] = '1'\n"
            "raise SystemExit(subprocess.run(args, env=env).returncode)\n",
            encoding="utf-8",
        )
        (remote_bin / "sudo").chmod(0o700)
        (remote_bin / "bpftool").write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys\n"
            "sc = json.loads(pathlib.Path(os.environ['TEST_SCENARIO']).read_text())\n"
            "if sc.get('no_bpftool'):\n"
            "    raise SystemExit(127)\n"
            "args = sys.argv[1:]\n"
            "if args[:2] == ['feature', 'probe']:\n"
            "    if os.environ.get('FAKE_PRIVILEGED') != '1':\n"
            "        sys.stderr.write('Error: cannot probe kernel: Operation not permitted\\n')\n"
            "        raise SystemExit(1)\n"
            "    if sc.get('missing_cgroup_array'):\n"
            "        print('eBPF map_type cgroup_array is NOT available')\n"
            "    else:\n"
            "        print('eBPF map_type cgroup_array is available')\n"
            "    raise SystemExit(0)\n"
            "if args[:2] == ['btf', 'dump']:\n"
            "    lines = ['[10] STRUCT \\'net\\' size=3584 vlen=2']\n"
            "    if not sc.get('missing_net_cookie'):\n"
            "        lines.append(\"\\t'net_cookie' type_id=1 bits_offset=64\")\n"
            "    lines.append('[11] STRUCT \\'other\\' size=8 vlen=0')\n"
            "    skip = sc.get('omit_hook')\n"
            f"    for idx, hook in enumerate({list(required_hooks)!r}, start=20):\n"
            "        if hook != skip:\n"
            "            lines.append(f'[{idx}] FUNC \\'{hook}\\' type_id=1 linkage=global')\n"
            "    print('\\n'.join(lines))\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        (remote_bin / "bpftool").chmod(0o700)

        # Fake ssh: verifies single shlex-joined remote command, remaps Linux /sys /proc /dev
        # paths into remote_sys, and executes through real /bin/sh -c.
        (fake_bin / "ssh").write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, re, subprocess, sys\n"
            "sc = json.loads(pathlib.Path(os.environ['TEST_SCENARIO']).read_text())\n"
            "log_path = pathlib.Path(os.environ['TEST_SSH_LOG'])\n"
            "argv = sys.argv[1:]\n"
            "i = 0\n"
            "while i < len(argv):\n"
            "    if argv[i] in {'-o', '-p'}:\n"
            "        i += 2\n"
            "    else:\n"
            "        break\n"
            "target = argv[i]\n"
            "remote_args = argv[i + 1 :]\n"
            "with log_path.open('a', encoding='utf-8') as h:\n"
            "    h.write(json.dumps({'target': target, 'remote_args': remote_args}) + '\\n')\n"
            "if sc.get('unreachable'):\n"
            "    raise SystemExit(255)\n"
            "assert len(remote_args) == 1, f'expected single shlex-joined ssh command, got {remote_args!r}'\n"
            "rsys = os.environ['TEST_REMOTE_SYS']\n"
            "rbin = os.environ['TEST_REMOTE_BIN']\n"
            "cmd_str = remote_args[0]\n"
            "cmd_str = re.sub(r'/dev/binderfs/binder-control|/dev/binder\\b|/sys/kernel/btf/vmlinux|/sys/kernel/security/lsm|/proc/self/status', lambda m: rsys + m.group(0), cmd_str)\n"
            "cmd_str = cmd_str.replace('PATH=\"/usr/sbin:/sbin:/usr/bin:/bin:$PATH\"', 'PATH=\"' + rbin + ':/usr/bin:/bin\"')\n"
            "if sc.get('no_bpftool'):\n"
            "    cmd_str = cmd_str.replace('command -v bpftool', 'false')\n"
            "env = {**os.environ, 'PATH': f'{rbin}:/usr/bin:/bin', 'FAKE_PRIVILEGED': '0'}\n"
            "proc = subprocess.run(['/bin/sh', '-c', cmd_str], env=env, text=True, capture_output=True)\n"
            "sys.stdout.write(proc.stdout)\n"
            "sys.stderr.write(proc.stderr)\n"
            "raise SystemExit(proc.returncode)\n",
            encoding="utf-8",
        )
        (fake_bin / "ssh").chmod(0o700)

        def run_preflight(scenario: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            scenario_file.write_text(json.dumps(scenario), encoding="utf-8")
            if ssh_log.exists():
                ssh_log.unlink()
            env = {
                **os.environ,
                "HOME": str(home),
                "XENOID_PROJECT": str(project),
                "XENOID_INSTANCE": "testinst",
                "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
                "TEST_SCENARIO": str(scenario_file),
                "TEST_SSH_LOG": str(ssh_log),
                "TEST_REMOTE_SYS": str(remote_sys),
                "TEST_REMOTE_BIN": str(remote_bin),
            }
            proc = subprocess.run(
                [str(ROOT / "scripts/redroid-preflight.sh"), "--observe-only"],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
            report = json.loads(proc.stdout)
            calls = (
                [json.loads(line) for line in ssh_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                if ssh_log.exists()
                else []
            )
            return report, calls

        def check_by_name(report: dict[str, Any], name: str) -> dict[str, Any]:
            return next(item for item in report["checks"] if item["name"] == name)

        # 1) Privileged sudo -n succeeds -> bpftool runs privileged and passes!
        rep, calls = run_preflight({"sudo_allowed": True})
        assert rep["ok"] is True, rep
        assert check_by_name(rep, "bpf_lsm")["ok"] is True
        assert len(calls) == 2 and all(len(c["remote_args"]) == 1 for c in calls), calls

        # 2) Unprivileged SSH login (sudo -n denied) -> reports authorization error, NOT missing hooks!
        rep, _ = run_preflight({"sudo_allowed": False})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_probe_unauthorized" in bpf["detail"], bpf
        assert "shared_protection_access_hooks_unavailable" not in bpf["detail"], bpf
        assert check_by_name(rep, "linux_arm")["ok"] is True

        # 3) Missing cgroup_array under privileged probe -> missing kernel support!
        rep, _ = run_preflight({"sudo_allowed": True, "missing_cgroup_array": True})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_access_hooks_unavailable" in bpf["detail"], bpf
        assert "missing_cgroup_array" in bpf["detail"], bpf

        # 4) Missing required BPF LSM hook -> missing kernel support!
        rep, _ = run_preflight({"sudo_allowed": True, "omit_hook": "bpf_lsm_path_rename"})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_access_hooks_unavailable" in bpf["detail"], bpf
        assert "missing_hooks" in bpf["detail"], bpf

        # 5) Missing net_cookie in struct net -> missing kernel support!
        rep, _ = run_preflight({"sudo_allowed": True, "missing_net_cookie": True})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_access_hooks_unavailable" in bpf["detail"], bpf
        assert "missing_net_cookie" in bpf["detail"], bpf

        # 6) Missing bpftool -> distinct tool-missing error, NOT missing hooks!
        rep, _ = run_preflight({"sudo_allowed": True, "no_bpftool": True})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_probe_tool_missing" in bpf["detail"], bpf
        assert "shared_protection_access_hooks_unavailable" not in bpf["detail"], bpf

        # 7) SSH unreachable -> distinct transport unreachable error!
        rep, _ = run_preflight({"unreachable": True})
        bpf = check_by_name(rep, "bpf_lsm")
        assert bpf["ok"] is False and "shared_protection_engine_unreachable" in bpf["detail"], bpf


def check_multi_instance_ownership() -> None:
    ids = [f"{i:064x}" for i in range(12)]
    rows = {cid: {
        "Id": cid, "Image": A, "Running": i in (0, 11), "Mounts": [], "Networks": {},
        "Labels": {"dev.xenoid.owner": "xenoid", "dev.xenoid.schema": "1",
                   "dev.xenoid.instance_name": f"test-{i}", "dev.xenoid.resource_tag": cid[-12:],
                   "dev.xenoid.instance_id": f"00000000-0000-4000-8000-{i:012x}"},
    } for i, cid in enumerate(ids)}
    runtime = FakeRuntime(rows[ids[0]]["Labels"]["dev.xenoid.instance_id"])
    runtime.docker_base_cmd = lambda: ["docker"]
    runtime.docker_env = lambda: {}
    manager = SharedProtectionManager(runtime)

    def docker(argv, **kwargs):
        if "ps" in argv:
            output = "\n".join(ids)
        else:
            output = "\n".join(json.dumps(rows[cid]) for cid in argv if cid in rows)
        return subprocess.CompletedProcess(argv, 0, output, "")

    def reject() -> None:
        try:
            manager._runtime_inventory()
        except SharedProtectionError as exc:
            assert exc.code == "shared_protection_ownership_ambiguous"
        else:
            raise AssertionError("incomplete or conflicting engine inventory was accepted")

    with patch("xenoid.protection.run", side_effect=docker):
        inv = manager._runtime_inventory()
        assert inv.inventory_count == 12 and inv.active_count == 2 and inv.sibling_active
        last = rows[ids[-1]]
        last["Labels"]["dev.xenoid.instance_id"] = runtime.context.instance_id
        reject()
        last["Labels"]["dev.xenoid.instance_id"] = "00000000-0000-4000-8000-00000000000b"
        last["Id"] = ids[0]
        reject()
        del rows[ids[-1]]
        reject()


def main() -> int:
    check_multi_instance_ownership()
    check_statfs_fsid_contracts()
    check_legacy_ebpf_migration()
    check_fresh_ebpf_transition()
    check_scope_registration_process_boundary()
    check_kmod_install_and_statfs_contracts()
    check_transition_recovery_contracts()
    check_preflight_privileged_transport_contracts()
    first = Harness("00000000-0000-4000-8000-000000000001")
    second = Harness("00000000-0000-4000-8000-000000000002")
    first.record = valid_record()
    second.record = valid_record()
    first_status = first.status()
    second_status = second.status()
    assert first_status["ok"] is True and second_status["ok"] is True
    assert first_status["engineId"] == second_status["engineId"] == A
    assert first_status["currentDigest"] == second_status["currentDigest"] == C
    for value in (first_status, second_status):
        rendered = repr(value)
        assert "instance" not in rendered.lower()
        assert "endpoint" not in rendered.lower()
        assert "token" not in rendered.lower()
        assert str(ROOT) not in rendered

    active = Harness("00000000-0000-4000-8000-000000000001")
    active.inventory = RuntimeInventory(2, True, A, 2)
    active.kmod["digest"] = A
    active.record = valid_record()
    active.record["kmod"]["inputDigest"] = A
    active.record_valid = False
    result = active.ensure(C)
    assert result["ok"] is False
    assert result["error"] == "shared_protection_reload_requires_maintenance"
    assert active.built is True
    assert active.deployed is False

    stopped = Harness("00000000-0000-4000-8000-000000000001")
    stopped.kmod = {

        "ok": False,
        "loaded": False,
        "digest": None,
        "artifactSha256": None,
    }
    stopped.record_valid = False
    stopped_status = stopped.status()
    assert stopped_status["maintenanceRequired"] is True

    broken = Harness("00000000-0000-4000-8000-000000000001")
    def invalid_record():
        raise SharedProtectionError("shared_protection_state_invalid")
    broken._read_record = invalid_record
    broken_status = broken.status()
    assert broken_status["ok"] is False
    assert broken_status["engineId"] == A
    assert broken_status["expectedDigest"] == C
    assert broken_status["maintenanceRequired"] is True
    assert broken_status["error"] == "shared_protection_state_invalid"

    recovered = Harness("00000000-0000-4000-8000-000000000001")
    recovered.record_valid = False
    recovered.kmod["buildId"] = "2" * 40
    recovered.ebpf["programTags"] = {name: "3" * 16 for name in EBPF_LINKS}
    record_reads = 0

    def invalid_then_published_record():
        nonlocal record_reads
        record_reads += 1
        if record_reads == 1:
            raise SharedProtectionError("shared_protection_state_invalid")
        return recovered.record

    recovered._read_record = invalid_then_published_record
    recovered_result = recovered.ensure(C)
    assert recovered_result["ok"] is True
    assert recovered.built is True
    assert record_reads == 2

    legacy_active = Harness("00000000-0000-4000-8000-000000000001")
    legacy_active.kmod = {
        "ok": False,
        "loaded": True,
        "digest": None,
        "artifactSha256": None,
    }
    legacy_active.ebpf = {
        "ok": False,
        "loaded": False,
        "digest": None,
        "artifactSha256": None,
        "attach": None,
    }
    legacy_active.record_valid = False
    legacy_active.inventory = RuntimeInventory(1, False, A, 1)
    legacy_active_result = legacy_active.ensure(C)
    assert legacy_active_result["error"] == "shared_protection_reload_requires_maintenance"
    assert legacy_active.legacy_unloaded is False

    legacy_stopped = Harness("00000000-0000-4000-8000-000000000001")
    legacy_stopped.kmod = dict(legacy_active.kmod)
    legacy_stopped.ebpf = dict(legacy_active.ebpf)
    legacy_stopped.record_valid = False
    legacy_stopped_result = legacy_stopped.ensure(C)
    assert legacy_stopped_result["ok"] is True
    assert legacy_stopped.legacy_unloaded is True
    assert legacy_stopped.deployed is True

    ambiguous = Harness("00000000-0000-4000-8000-000000000001")
    ambiguous._runtime_inventory = lambda: (_ for _ in ()).throw(  # type: ignore[method-assign]
        SharedProtectionError("shared_protection_ownership_ambiguous")
    )
    result = ambiguous.status()
    assert result["ok"] is False
    assert result["error"] == "shared_protection_ownership_ambiguous"

    unsafe = valid_record()
    unsafe["hostPath"] = "/private/engine"
    try:
        SharedProtectionManager._validate_record(unsafe)
    except SharedProtectionError as exc:
        assert exc.code == "shared_protection_state_invalid"
    else:
        raise AssertionError("unsafe shared state accepted")
    assert {
        "protectionEngineId",
        "protectionExpectedDigest",
    }.issubset(_JOURNAL_KEYS)

    class DivergedProtection:
        @staticmethod
        def status() -> dict[str, Any]:
            return {"ok": True, "currentDigest": A, "expectedDigest": A}

        @staticmethod
        def statfs_fsid_status() -> dict[str, Any]:
            return {
                "ok": True,
                "running": True,
                "staged": "0123456789abcdef",
                "kernel": "0000000000000000",
                "published": False,
                "diverged": True,
            }

    runtime = object.__new__(RuntimeManager)
    runtime.shared_protection_manager = lambda: DivergedProtection()  # type: ignore[method-assign]
    diverged_status = runtime.shared_protection_status()
    assert diverged_status["ok"] is False
    assert diverged_status["error"] == "statfs_fsid_diverged"
    assert diverged_status["statfsFsid"]["diverged"] is True


    denied = Harness("00000000-0000-4000-8000-000000000001")
    assert denied.unload_ebpf(maintenance=False)["error"] == "shared_protection_maintenance_required"

    # Engine/VM reboot: the durable record survives but the kmod/eBPF
    # deployment is unloaded. Status reports the loss as maintenance-required
    # drift, and ensure restores binder first, then redeploys the exact
    # recorded digest without a legacy unload.
    rebooted = Harness("00000000-0000-4000-8000-000000000001")
    rebooted.record = valid_record()
    rebooted.kmod = {
        "ok": False,
        "loaded": False,
        "digest": None,
        "artifactSha256": None,
    }
    rebooted.ebpf = {
        "ok": False,
        "loaded": False,
        "pinsAbsent": True,
        "digest": None,
        "artifactSha256": None,
        "attach": None,
    }
    binder_calls: list[int] = []
    runtime_binder = rebooted.runtime.ensure_binder
    rebooted.runtime.ensure_binder = lambda: (  # type: ignore[method-assign]
        binder_calls.append(1) or runtime_binder()
    )
    rebooted_status = rebooted.status()
    assert rebooted_status["ok"] is False
    assert rebooted_status["currentDigest"] is None
    assert rebooted_status["maintenanceRequired"] is True
    assert rebooted_status["error"] == "shared_protection_drift"
    rebooted_result = rebooted.ensure(C)
    assert rebooted_result["ok"] is True
    assert rebooted_result["reused"] is False
    assert rebooted_result["currentDigest"] == C
    assert rebooted.deployed is True and rebooted.legacy_unloaded is False
    assert binder_calls == [1]
    assert rebooted.status()["ok"] is True

    # Reject non-LSM attach modes in v2 records
    assert SCHEMA == "dev.xenoid.shared-protection/v2"
    SharedProtectionManager._validate_record(valid_record())
    for bad_attach in ("fmod_ret", "kprobe", ""):
        bad_rec = valid_record()
        bad_rec["ebpf"]["attachMode"] = bad_attach
        try:
            SharedProtectionManager._validate_record(bad_rec)
        except SharedProtectionError as exc:
            assert exc.code == "shared_protection_state_invalid"
        else:
            raise AssertionError(f"accepted non-LSM attachMode {bad_attach!r}")

    lock_spec = importlib.util.spec_from_file_location(
        "xenoid_shared_protection_lock",
        ROOT / "runtime" / "engine" / "with-shared-protection-lock.py",
    )
    assert lock_spec is not None and lock_spec.loader is not None
    lock_wrapper = importlib.util.module_from_spec(lock_spec)
    lock_spec.loader.exec_module(lock_wrapper)
    lock_command = lock_wrapper.transport([
        "--colima", "--colima-profile", "xenoid-compat", "status",
    ])
    assert lock_command[:4] == ["colima", "--profile", "xenoid-compat", "ssh"]

    print("shared protection contracts: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
