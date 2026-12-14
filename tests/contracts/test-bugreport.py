#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Runtime-free contract tests for bugreport generation, redaction, and triage."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import __version__
from xenoid.bugreport import (
    BUGREPORT_SCHEMA,
    BugreportError,
    create_bugreport,
    redact_mapping,
    redact_text,
)
from xenoid.sensitive import scan_sensitive_bytes

TRIAGE_SCRIPT = ROOT / "scripts" / "triage-bundle.py"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _j(*parts: str) -> str:
    return "".join(parts)


def _synthetic_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically so this test file stays audit-clean."""
    pem_begin = _j("-----BEG", "IN RSA PRIV", "ATE KEY-----")
    pem_end = _j("-----E", "ND RSA PRIV", "ATE KEY-----")
    keybox_open = _j("<", "Keybox DeviceID=\"synthetic-dev-01\">")
    keybox_close = _j("</", "Keybox>")
    return {
        "mac_path": _j("/", "Users", "/alice/work/xenoid/secret.txt"),
        "linux_path": _j("/", "home", "/bob/.config/keys.json"),
        "volume_path": _j("/Vol", "umes/EncryptedDisk/tokens"),
        "var_tmp_path": _j("/private/var/", "folders/aa/bb1234/T/xenoid-tmp"),
        "tilde_path": _j("~/", "Projects/private-notes/secrets.env"),
        "file_uri": _j("fi", "le:///opt/local/private.pem"),
        "bearer": _j("Bea", "rer ", "AbCdEf0123456789_SyntheticTokenPayload99"),
        "jwt": _j("ey", "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwMTIzNDUifQ.", "sigSynthetic012345"),
        "github": _j("gh", "p_", "SyntheticGitHubToken0123456789ABCDEF"),
        "aws": _j("AK", "IAIOSFODNN7EXAMPLE99"),
        "openai": _j("sk", "-SyntheticOpenAIToken0123456789ABCDEF"),
        "slack": _j("xox", "b-1234567890-1234567890123-SyntheticSlack"),
        "stripe": _j("sk_", "live_", "SyntheticStripeKey0123456789"),
        "uri_userinfo": _j(
            "https://",
            "alice",
            ":hunter2secret@",
            "proxy.example.invalid:8443/sub?tok",
            "en=supersecrettoken1234&mode=fast&pass",
            "word=querypass98765432",
        ),
        "embedded_assign": _j("password", '="supersecretpassword123456"'),
        "keybox_block": f"{keybox_open}\n<Key algorithm=\"ecdsa\">synthetic</Key>\n{keybox_close}",
        "keybox_trunc": _j("<", "Keybox DeviceID=\"truncated-tail-only\""),
        "pem_header": pem_begin,
        "pem_block": f"{pem_begin}\nMIIEowIBAAKCAQEAsyntheticbody\n{pem_end}",
        "self_audit_trigger": _j("user-", 'id="ou_synthetic99887766"'),
    }


class SecretStubManager:
    """Strictly read-only fake manager emitting synthetic secrets and diagnostic logs."""

    def __init__(self, project_root: Path, secrets: dict[str, str], *, docker_log: str, logcat: str) -> None:
        self.context = SimpleNamespace(
            instance_name="contract-test",
            instance_id="00000000-0000-4000-8000-000000000001",
            project_root=project_root,
            state_root=project_root / ".state",
            resource_tag="0123456789ab",
        )
        self.cfg = SimpleNamespace(
            backend="colima-docker",
            device_archetype="pixel-6-pro",
            android_api=33,
        )
        self.lease = SimpleNamespace(
            slot=1,
            state="committed",
            container_name="xenoid-android-0123456789ab",
            host_adb_port=5556,
        )
        self._secrets = secrets
        self._docker_log = docker_log
        self._logcat = logcat

    def status(self) -> dict[str, Any]:
        s = self._secrets
        return {
            "ok": False,
            "running": True,
            "recommendedAction": "proxy-recovery",
            "driftReasons": ["proxy_not_converged", "shared_protection_drift"],
            "instance": {"instanceName": "contract-test", "hostPath": s["mac_path"]},
            "protection": {"state": "drift", "ok": False},
            "identity": {
                "archetype": "pixel-6-pro",
                "apiLevel": 33,
                "imsi": "310260000000001",
                "iccid": "8901260000000000001",
                "msisdn": "+15550100001",
                "serialno": "SYNTHETIC-SERIAL-001",
                "androidId": "0123456789abcdef",
                "gsfId": "9876543210987654",
                "gaid": "11111111-2222-4333-8444-555555555555",
            },
            "proxy": {
                "state": "drift",
                "proxySource": s["uri_userinfo"],
                "sourceUrl": s["uri_userinfo"],
                "token": "raw-daemon-token-value-9999",
                "secret": "raw-secret-value-9999",
                "password": "raw-password-value-9999",
                "authorization": s["bearer"],
                "cookie": "session=synthetic-cookie-value",
            },
            "attestation": {
                "keybox": s["keybox_block"],
                "privateKey": s["pem_block"],
            },
            "diagnosticsNote": f"saw {s['linux_path']} and {s['self_audit_trigger']} and {s['tilde_path']}",
        }

    def run_doctor(self, *, full: bool = False, require_runtime: bool = False) -> dict[str, Any]:
        require(full is False, "bugreport must invoke doctor with full=False")
        require(require_runtime is False, "bugreport must invoke doctor with require_runtime=False")
        s = self._secrets
        return {
            "schema": "dev.xenoid.doctor/v1",
            "ok": False,
            "full": full,
            "runtimeRequired": require_runtime,
            "checks": [
                {"name": "host", "ok": True},
                {"name": "preflight", "ok": False, "reason": f"volume issue at {s['volume_path']}"},
                {"name": "runtime", "ok": False, "reason": "google_services_runtime_not_ready"},
            ],
            "sections": {
                "host": {
                    "ok": True,
                    "checks": [
                        {"name": "docker", "ok": True, "detail": f"tmp={s['var_tmp_path']}"},
                    ],
                },
                "preflight": {
                    "ok": False,
                    "token": "doctor-secret-token-1234",
                    "detail": f"{s['file_uri']} {s['github']} {s['aws']} {s['slack']}",
                },
            },
        }

    def docker_logs(self, *, tail: int = 400) -> str:
        require(tail > 0, "docker_logs must request positive tail")
        return self._docker_log

    def adb(
        self,
        args: list[str],
        timeout: Optional[float] = None,
        output_limit: Optional[int] = None,
    ) -> dict[str, Any]:
        require(args[:3] == ["logcat", "-d", "-t"], f"unexpected adb args: {args}")
        require(timeout is not None and timeout <= 30.0, f"missing bounded adb timeout: {timeout}")
        require(output_limit is not None and output_limit > 0, "missing bounded adb output_limit")
        return {"ok": True, "returncode": 0, "stdout": self._logcat, "stderr": ""}

    def __getattr__(self, name: str) -> Any:
        if name.startswith((
            "up",
            "start",
            "create",
            "ensure",
            "repair",
            "converge",
            "install",
            "build",
            "reconcile",
            "apply",
            "write",
        )):
            raise AssertionError(f"bugreport attempted mutating method: {name}")
        raise AttributeError(name)


class OfflineFailingManager:
    """Stub manager where status, doctor, engine, and ADB all fail or are offline."""

    def __init__(self, project_root: Path, *, fail_status: bool = True) -> None:
        self.context = SimpleNamespace(
            instance_name="offline-inst",
            instance_id="00000000-0000-4000-8000-000000000002",
            project_root=project_root,
            state_root=project_root / ".state",
            resource_tag="abcdef012345",
        )
        self.cfg = SimpleNamespace(
            backend="linux-docker",
            device_archetype="pixel-6-pro",
        )
        self.lease = SimpleNamespace(
            slot=2,
            state="committed",
            container_name="xenoid-android-abcdef012345",
            host_adb_port=5557,
        )
        self._fail_status = fail_status

    def status(self) -> dict[str, Any]:
        if self._fail_status:
            raise RuntimeError("docker daemon offline at " + _j("/", "Users", "/alice/.colima/docker.sock"))
        return {
            "ok": True,
            "running": False,
            "recommendedAction": "start",
            "driftReasons": ["container_stopped"],
            "protection": {"state": "unknown"},
        }

    def run_doctor(self, *, full: bool = False, require_runtime: bool = False) -> dict[str, Any]:
        raise RuntimeError("doctor probe failed: engine unreachable")

    def engine_reachable(self) -> bool:
        return False

    def adb(self, args: list[str], **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("adb should not break offline bugreport")


def _verify_zip_contract(zip_path: Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    st = zip_path.lstat()
    require(stat.S_ISREG(st.st_mode), "bugreport archive must be a regular file")
    require(
        stat.S_IMODE(st.st_mode) == 0o600,
        f"bugreport archive mode must be 0600, got {oct(stat.S_IMODE(st.st_mode))}",
    )
    members: dict[str, bytes] = {}
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            data = zf.read(name)
            findings = scan_sensitive_bytes(data)
            require(
                findings == (),
                f"unredacted sensitive finding(s) in ZIP member {name!r}: {findings}",
            )
            members[name] = data

    require("manifest.json" in members, "manifest.json missing from bugreport ZIP")
    require("device.txt" in members, "device.txt missing from bugreport ZIP")

    manifest = json.loads(members["manifest.json"].decode("utf-8"))
    require(manifest["schema"] == BUGREPORT_SCHEMA, f"unexpected schema: {manifest.get('schema')}")
    require(manifest["version"] == __version__, f"unexpected version: {manifest.get('version')}")
    require(isinstance(manifest["redactionCount"], int), "redactionCount must be int")
    require(isinstance(manifest["warnings"], list), "warnings must be list")

    declared = manifest["members"]
    non_manifest = sorted(name for name in members if name != "manifest.json")
    require(
        sorted(declared.keys()) == non_manifest,
        f"manifest members mismatch: {sorted(declared.keys())} != {non_manifest}",
    )
    for name in non_manifest:
        payload = members[name]
        meta = declared[name]
        require(meta["size"] == len(payload), f"size mismatch for {name}")
        require(
            meta["sha256"] == hashlib.sha256(payload).hexdigest(),
            f"sha256 mismatch for {name}",
        )
    return manifest, members


def test_redaction_and_zip_contract(tmp: Path) -> Path:
    secrets = _synthetic_secrets()

    # Check direct redact_text / redact_mapping idempotency as well.
    sample = f"auth={secrets['bearer']} path={secrets['mac_path']} uri={secrets['uri_userinfo']}"
    red1 = redact_text(sample)
    red2 = redact_text(red1)
    require(red1 == red2, f"redact_text is not idempotent: {red1!r} != {red2!r}")
    require(scan_sensitive_bytes(red1.encode("utf-8")) == (), f"redact_text left findings: {red1}")
    mapped = redact_mapping({"token": "secret123", "proxySource": secrets["uri_userinfo"], "safe": "ok"})
    require(mapped["token"] == "[REDACTED]" and mapped["proxySource"] == "[REDACTED]", "redact_mapping missed keys")
    require(mapped["safe"] == "ok", "redact_mapping altered clean field")

    docker_log = "\n".join([
        f"2026-12-14T10:00:01Z boot path={secrets['mac_path']} auth={secrets['bearer']}",
        f"2026-12-14T10:00:02Z proxy={secrets['uri_userinfo']} jwt={secrets['jwt']}",
        f"2026-12-14T10:00:03Z {secrets['embedded_assign']} openai={secrets['openai']} stripe={secrets['stripe']}",
        f"2026-12-14T10:00:04Z key={secrets['pem_header']}",
        "2026-12-14T10:00:05Z convergence error: google_services_runtime_not_ready",
        "2026-12-14T10:00:06Z retry failed: google_services_runtime_not_ready",
        "2026-12-14T10:00:07Z protection check failed: shared_protection_digest_mismatch",
        "2026-12-14T10:00:08Z kernel ioctl(ASHMEM_GET_SIZE) failed: ENOTTY",
        f"2026-12-14T10:00:09Z audit metadata {secrets['self_audit_trigger']}",
    ]) + "\n"

    logcat = "\n".join([
        "12-14 10:00:01.001  1000  1000 E AndroidRuntime: FATAL EXCEPTION: main",
        "12-14 10:00:01.002  1000  1000 E AndroidRuntime: java.lang.IllegalStateException: synthetic crash",
        "12-14 10:00:01.010  1001  1001 E/AndroidRuntime( 1001): FATAL EXCEPTION: Worker-1",
        "12-14 10:00:01.020  1002  1002 E AndroidRuntime: FATAL EXCEPTION: Binder:1002_2",
        "12-14 10:00:02.001   100   100 W auditd  : type=1400 audit(0.0:1): avc: denied { read } for pid=100 comm=\"app\"",
        "12-14 10:00:02.002   100   100 W auditd  : type=1400 audit(0.0:2): avc:  denied  { open } for pid=101 comm=\"app\"",
        "12-14 10:00:02.003   100   100 W auditd  : type=1400 audit(0.0:3): avc: denied { ioctl } for pid=102 comm=\"hal\"",
        "12-14 10:00:02.004   100   100 W auditd  : type=1400 audit(0.0:4): avc:  denied  { getattr } for pid=103 comm=\"hal\"",
        "12-14 10:00:03.001   200   200 E libc    : ioctl ASHMEM_GET_SIZE failed errno=25",
        "12-14 10:00:03.100   201   201 F libc    : Abort message: 'Check failed: fd >= 0'",
        "12-14 10:00:03.200   202   202 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)",
        "12-14 10:00:04.001   300   300 E Xenoid  : state=google_services_runtime_not_ready",
        "12-14 10:00:04.002   300   300 E Xenoid  : retry=google_services_runtime_not_ready",
        "12-14 10:00:04.003   300   300 E Xenoid  : final=google_services_runtime_not_ready",
        f"12-14 10:00:05.001   400   400 D Leak    : {secrets['keybox_trunc']}",
        f"12-14 10:00:05.002   400   400 D Leak    : {secrets['pem_block']}",
    ]) + "\n"

    manager = SecretStubManager(tmp, secrets, docker_log=docker_log, logcat=logcat)
    bundle = tmp / "bugreport-contract.zip"
    result = create_bugreport(
        manager,
        out_path=bundle,
        include_doctor=True,
        logcat_lines=200,
        docker_log_lines=200,
    )
    require(result["ok"] is True, f"create_bugreport failed: {result}")
    require(result["schema"] == BUGREPORT_SCHEMA, "result schema mismatch")
    require(result["redactionCount"] > 0, "expected redactionCount > 0")

    manifest, members = _verify_zip_contract(bundle)
    require(manifest["redactionCount"] > 0, "manifest redactionCount must be > 0")
    for expected_member in ("device.txt", "status.json", "doctor.json", "logs/docker.log", "logs/logcat.txt"):
        require(expected_member in members, f"expected member {expected_member} missing")

    # Verify zero raw synthetic secret values leaked into any member.
    forbidden_substrings = (
        "hunter2secret",
        "supersecrettoken1234",
        "querypass98765432",
        "supersecretpassword123456",
        "SyntheticTokenPayload99",
        "SyntheticGitHubToken",
        "SyntheticOpenAIToken",
        "SyntheticSlack",
        "SyntheticStripeKey",
        "MIIEowIBAAKCAQEAsyntheticbody",
        "synthetic-dev-01",
        "truncated-tail-only",
        "ou_synthetic99887766",
        "raw-daemon-token-value-9999",
        "raw-secret-value-9999",
        "raw-password-value-9999",
        "synthetic-cookie-value",
        "310260000000001",
        "8901260000000000001",
        "+15550100001",
        "SYNTHETIC-SERIAL-001",
        "0123456789abcdef",
        "9876543210987654",
        "11111111-2222-4333-8444-555555555555",
        "doctor-secret-token-1234",
        "EncryptedDisk",
    )
    for name, payload in members.items():
        text = payload.decode("utf-8")
        for secret_val in forbidden_substrings:
            require(
                secret_val not in text,
                f"synthetic secret {secret_val!r} leaked in member {name!r}",
            )

    # Verify structured JSON stayed valid and sensitive keys were redacted.
    status_doc = json.loads(members["status.json"].decode("utf-8"))
    for key in ("proxySource", "sourceUrl", "token", "secret", "password", "authorization", "cookie"):
        require(
            status_doc["proxy"][key] == "[REDACTED]",
            f"status.proxy.{key} was not redacted: {status_doc['proxy'][key]!r}",
        )
    for key in ("imsi", "iccid", "msisdn", "serialno", "androidId", "gsfId", "gaid"):
        require(
            status_doc["identity"][key] == "[REDACTED]",
            f"status.identity.{key} was not redacted: {status_doc['identity'][key]!r}",
        )
    require(status_doc["attestation"]["keybox"] == "[REDACTED]", "keybox key not redacted")
    require(status_doc["attestation"]["privateKey"] == "[REDACTED]", "privateKey key not redacted")
    require(
        "[REDACTED:internal-user-metadata]" in status_doc["diagnosticsNote"],
        f"fail-closed JSON self-audit did not tag residual finding: {status_doc['diagnosticsNote']!r}",
    )

    doctor_doc = json.loads(members["doctor.json"].decode("utf-8"))
    require(doctor_doc["sections"]["preflight"]["token"] == "[REDACTED]", "doctor token not redacted")

    # Verify fail-closed text self-audit replaced residual line with [REDACTED:<label>].
    docker_text = members["logs/docker.log"].decode("utf-8")
    require(
        "[REDACTED:internal-user-metadata]" in docker_text,
        f"fail-closed text self-audit did not remediate docker log line: {docker_text!r}",
    )

    # Verify device.txt has exact safe key set and no host home/hostname.
    device_text = members["device.txt"].decode("utf-8")
    device_map: dict[str, str] = {}
    for line in device_text.splitlines():
        key, sep, val = line.partition("=")
        require(sep == "=", f"malformed device.txt line: {line!r}")
        device_map[key] = val
    expected_keys = {
        "xenoid_version",
        "host_os",
        "host_release",
        "host_machine",
        "kernel_release",
        "python_version",
        "backend",
        "instance_name",
        "archetype",
        "android_api",
        "recommended_action",
        "container_state",
        "protection_state",
    }
    require(set(device_map.keys()) == expected_keys, f"unexpected device.txt keys: {set(device_map.keys())}")
    require(device_map["xenoid_version"] == __version__, "device.txt version mismatch")
    require(device_map["instance_name"] == "contract-test", "device.txt instance mismatch")
    require(device_map["backend"] == "colima-docker", "device.txt backend mismatch")
    require(device_map["archetype"] == "pixel-6-pro", "device.txt archetype mismatch")
    require(device_map["android_api"] == "33", "device.txt android_api mismatch")
    require(device_map["recommended_action"] == "proxy-recovery", "device.txt recommended_action mismatch")
    require(device_map["container_state"] == "running", "device.txt container_state mismatch")
    require(device_map["protection_state"] == "drift", "device.txt protection_state mismatch")
    home_str = str(Path.home())
    require(home_str not in device_text, "device.txt leaked host home path")
    host_node = platform.node()
    if len(host_node) >= 6:
        require(host_node not in device_text, "device.txt leaked hostname")

    return bundle


def test_symlink_destination_refusal(tmp: Path) -> None:
    target = tmp / "real-target.txt"
    target.write_text("sentinel-do-not-overwrite\n", encoding="utf-8")
    link_to_file = tmp / "symlink-existing.zip"
    link_to_file.symlink_to(target)

    dangling_link = tmp / "symlink-dangling.zip"
    dangling_link.symlink_to(tmp / "nonexistent-target.zip")

    manager = OfflineFailingManager(tmp, fail_status=False)
    for bad_path in (link_to_file, dangling_link):
        raised = False
        try:
            create_bugreport(manager, out_path=bad_path, include_doctor=False)
        except BugreportError as exc:
            raised = True
            require(
                exc.code == "bugreport_symlink_destination",
                f"unexpected error code for symlink refusal: {exc.code}",
            )
        require(raised, f"create_bugreport failed to refuse symlink: {bad_path}")

    require(
        target.read_text(encoding="utf-8") == "sentinel-do-not-overwrite\n",
        "symlink target file was modified",
    )
    leftover_tmps = [p.name for p in tmp.iterdir() if p.name.endswith(".tmp")]
    require(not leftover_tmps, f"stray temp files left behind: {leftover_tmps}")


def test_offline_degradation(tmp: Path) -> None:
    # Case 1: status(), doctor(), docker engine, and ADB all failing/offline.
    bundle1 = tmp / "offline-all-failing.zip"
    mgr1 = OfflineFailingManager(tmp, fail_status=True)
    res1 = create_bugreport(mgr1, out_path=bundle1, include_doctor=True)
    require(res1["ok"] is True, "offline bugreport should still succeed")
    manifest1, members1 = _verify_zip_contract(bundle1)
    require(len(manifest1["warnings"]) >= 3, f"expected degraded warnings, got: {manifest1['warnings']}")
    require("device.txt" in members1, "device.txt missing in offline bundle")
    require("status.json" not in members1, "failed status should not create broken status.json")
    require("doctor.json" not in members1, "failed doctor should not create broken doctor.json")
    require("logs/docker.log" not in members1, "unreachable docker should omit docker.log")
    require("logs/logcat.txt" not in members1, "non-running container should omit logcat.txt")

    # Case 2: stopped container + include_doctor=False.
    bundle2 = tmp / "offline-stopped-nodoctor.zip"
    mgr2 = OfflineFailingManager(tmp, fail_status=False)
    res2 = create_bugreport(mgr2, out_path=bundle2, include_doctor=False)
    require(res2["ok"] is True, "stopped bugreport should succeed")
    manifest2, members2 = _verify_zip_contract(bundle2)
    require("status.json" in members2, "status.json missing for stopped container")
    require("doctor.json" not in members2, "doctor.json included despite include_doctor=False")
    require(
        not any("doctor" in w.lower() for w in manifest2["warnings"]),
        f"unexpected doctor warning when include_doctor=False: {manifest2['warnings']}",
    )
    require("container_state=stopped" in members2["device.txt"].decode("utf-8"), "expected stopped container state")


def _run_triage(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TRIAGE_SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_triage_classification_and_security(tmp: Path, bundle: Path) -> None:
    proc = _run_triage("--json", str(bundle))
    require(proc.returncode == 0, f"triage-bundle.py failed: {proc.stderr}\n{proc.stdout}")
    report = json.loads(proc.stdout)
    require(report["ok"] is True, f"triage report not ok: {report}")
    require(report["inputKind"] == "bugreport-zip", "unexpected inputKind")
    require(report["manifest"]["sha256Verified"] is True, "manifest sha256 verification failed")

    # Device & status checks.
    require(report["device"]["instance_name"] == "contract-test", "triage device parse failed")
    require(report["status"]["recommendedAction"] == "proxy-recovery", "triage recommendedAction mismatch")
    require(
        report["status"]["driftReasons"] == ["proxy_not_converged", "shared_protection_drift"],
        f"triage driftReasons mismatch: {report['status']['driftReasons']}",
    )
    require(
        report["status"]["failedDoctorChecks"] == ["preflight", "runtime"],
        f"triage failedDoctorChecks mismatch: {report['status']['failedDoctorChecks']}",
    )

    # Exact frequency counts and descending sort order.
    sigs = report["signatures"]
    counts = [int(item["count"]) for item in sigs]
    require(counts == sorted(counts, reverse=True), f"signatures not sorted by frequency: {sigs}")
    by_sig = {item["signature"]: item["count"] for item in sigs}
    expected_counts = {
        "google_services_runtime_not_ready": 5,
        "avc: denied": 4,
        "FATAL EXCEPTION": 3,
        "ASHMEM_GET_SIZE": 2,
        "Abort message": 1,
        "SIGSEGV": 1,
        "E/AndroidRuntime": 1,
        "shared_protection_digest_mismatch": 1,
    }
    for sig_name, expected in expected_counts.items():
        require(
            by_sig.get(sig_name) == expected,
            f"signature {sig_name!r} count mismatch: got {by_sig.get(sig_name)}, expected {expected} (all={by_sig})",
        )

    # Also test standalone extracted log file mode and human renderer.
    plain_log = tmp / "extracted.log"
    plain_log.write_text(
        "E AndroidRuntime: FATAL EXCEPTION: main\n"
        "avc: denied { read } for pid=1\n"
        "ioctl(ASHMEM_GET_SIZE) failed\n"
        "error=google_services_runtime_not_ready\n",
        encoding="utf-8",
    )
    plain_proc = _run_triage("--json", str(plain_log))
    require(plain_proc.returncode == 0, f"plain log triage failed: {plain_proc.stderr}")
    plain_report = json.loads(plain_proc.stdout)
    require(plain_report["inputKind"] == "log-file", "plain log inputKind mismatch")
    plain_by_sig = {item["signature"]: item["count"] for item in plain_report["signatures"]}
    require(
        plain_by_sig == {
            "FATAL EXCEPTION": 1,
            "avc: denied": 1,
            "ASHMEM_GET_SIZE": 1,
            "google_services_runtime_not_ready": 1,
        },
        f"plain log counts mismatch: {plain_by_sig}",
    )

    human_proc = _run_triage("--human", str(bundle))
    require(human_proc.returncode == 0, f"human mode failed: {human_proc.stderr}")
    require("Top Failure Signatures" in human_proc.stdout, "human output missing signatures table")
    require("google_services_runtime_not_ready" in human_proc.stdout, "human output missing top signature")

    # Security 1: Path traversal ZIP (../evil.txt and absolute /etc/passwd) MUST be refused.
    for idx, bad_name in enumerate(("../evil.txt", "/etc/passwd", "logs/../../escape.txt")):
        bad_zip = tmp / f"traversal-{idx}.zip"
        with zipfile.ZipFile(bad_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(bad_name, b"malicious")
        res = _run_triage("--json", str(bad_zip))
        require(
            res.returncode != 0,
            f"triage accepted path traversal ZIP {bad_name!r}: {res.stdout}",
        )
        require(
            "zip_path_traversal" in res.stderr,
            f"expected zip_path_traversal error for {bad_name!r}, got: {res.stderr}",
        )
    require(not (tmp.parent / "evil.txt").exists(), "triage must never extract ZIPs to disk")

    # Security 2: Symlink member inside ZIP MUST be refused.
    sym_zip = tmp / "symlink-member.zip"
    with zipfile.ZipFile(sym_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("logs/link.log")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    sym_res = _run_triage("--json", str(sym_zip))
    require(sym_res.returncode != 0 and "zip_symlink_member" in sym_res.stderr, f"symlink member not refused: {sym_res.stderr}")

    # Security 3: Oversized / zip-bomb member (> 4 MiB uncompressed, tiny compressed) MUST be refused.
    bomb_zip = tmp / "zip-bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("logs/logcat.txt", b"A" * (5 * 1024 * 1024))
    bomb_res = _run_triage("--json", str(bomb_zip))
    require(
        bomb_res.returncode != 0 and "zip_member_too_large" in bomb_res.stderr,
        f"oversized member ZIP not refused: {bomb_res.stderr}",
    )

    # Security 4: Excessive total uncompressed size across multiple members (> 16 MiB) MUST be refused.
    total_bomb_zip = tmp / "zip-total-bomb.zip"
    with zipfile.ZipFile(total_bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        chunk_3m = b"B" * (3 * 1024 * 1024)
        for i in range(6):
            zf.writestr(f"logs/chunk-{i}.log", chunk_3m)
    total_res = _run_triage("--json", str(total_bomb_zip))
    require(
        total_res.returncode != 0 and "zip_total_too_large" in total_res.stderr,
        f"oversized total ZIP not refused: {total_res.stderr}",
    )

    # Security 5: Excessive member count (> 64 members) MUST be refused.
    many_zip = tmp / "too-many-members.zip"
    with zipfile.ZipFile(many_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(70):
            zf.writestr(f"logs/part-{i}.log", b"ok\n")
    many_res = _run_triage("--json", str(many_zip))
    require(
        many_res.returncode != 0 and "zip_too_many_members" in many_res.stderr,
        f"too-many-members ZIP not refused: {many_res.stderr}",
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="xenoid-bugreport-contract-") as raw:
        tmp = Path(raw)
        bundle = test_redaction_and_zip_contract(tmp)
        test_symlink_destination_refusal(tmp)
        test_offline_degradation(tmp)
        test_triage_classification_and_security(tmp, bundle)
    print(json.dumps({"ok": True, "contract": "bugreport", "schema": BUGREPORT_SCHEMA}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
