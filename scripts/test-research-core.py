#!/usr/bin/env python3
"""Runtime-free, deterministic, adversarial contract tests for M4 research core.

Covers:
- src/xenoid/research.py
- scripts/xenoid-research-helper.sh

Verifies real RuntimeManager adapter compatibility, Python 3.9 compatibility,
privacy hygiene, app lifecycle (install/uninstall/start/stop/clear/list/info/
grant/revoke + APK v2/v3 signer extraction), bounded logcat ring, ADB forward
and reverse forwarding with collision checks and fast no-op reconciliation,
JDWP debug control, host-only tcpdump capture with zero guest footprint and
atomic PCAP transfer, host-only tc netem/tbf network shaping and explicit
macOS VM capability errors, reversible system CA push/removal/rollback with
private-key rejection, opt-in stealth Frida session with guaranteed cleanup
and complete runtime restart, and post-up host inspection reconciliation.
"""

from __future__ import annotations

import ast
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any, Iterator, Mapping, Optional, Sequence
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "src"))

from xenoid.backend import RuntimeManager  # noqa: E402
from xenoid.config import initialize_instance  # noqa: E402
from xenoid.daemon_client import INSPECTION_STATUS_SCHEMA  # noqa: E402
from xenoid.research import (  # noqa: E402
    APP_SCHEMA,
    CAPABILITY_SCHEMA,
    CAPTURE_SCHEMA,
    FRIDA_SESSION_SCHEMA,
    INSPECTION_CLEANUP_SCHEMA,
    JDWP_SCHEMA,
    LOGCAT_SCHEMA,
    NETWORK_SHAPING_SCHEMA,
    PORT_FORWARD_SCHEMA,
    PROTECTED_CONTROL_PACKAGE,
    SYSTEM_CA_SCHEMA,
    LogcatRingBuffer,
    ResearchController,
    ResearchError,
    ResearchRuntimeAdapter,
    parse_and_validate_ca_certificate,
    validate_bpf_filter,
    validate_network_profile,
    validate_package_name,
    validate_permission_name,
)
from xenoid.sensitive import scan_sensitive_bytes  # noqa: E402


OWNED_FILES = (
    ROOT / "src" / "xenoid" / "research.py",
    ROOT / "scripts" / "xenoid-research-helper.sh",
    Path(__file__).resolve(),
)
CJK_RE = re.compile(r"[\u3400-\u9fff]")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


# ----------------------------------------------------------------------
# ASN.1 DER / APK synthetic fixture generators (zero real keys/material)
# ----------------------------------------------------------------------

def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _der_tlv(0x02, raw)


def _der_oid(raw_oid_body: bytes) -> bytes:
    return _der_tlv(0x06, raw_oid_body)


def _der_bitstring(raw: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + raw)


def _make_synthetic_x509_der(cn: str = "Xenoid Test CA", serial: int = 42) -> tuple[bytes, bytes]:
    """Build a structurally valid synthetic X.509 v3 DER certificate + raw subject DER."""
    # OID 2.5.4.3 (commonName) = 55 04 03
    cn_attr = _der_seq(_der_oid(b"\x55\x04\x03"), _der_tlv(0x0C, cn.encode("utf-8")))
    subject = _der_seq(_der_set(cn_attr))
    # OID 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
    alg_id = _der_seq(_der_oid(b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"), _der_tlv(0x05, b""))
    validity = _der_seq(
        _der_tlv(0x17, b"260101000000Z"),
        _der_tlv(0x17, b"360101000000Z"),
    )
    spki = _der_seq(alg_id, _der_bitstring(b"\x01\x02\x03\x04" * 8))
    version = _der_tlv(0xA0, _der_int(2))
    tbs = _der_seq(version, _der_int(serial), alg_id, subject, validity, subject, spki)
    cert_der = _der_seq(tbs, alg_id, _der_bitstring(b"\xaa\xbb\xcc\xdd" * 8))
    return cert_der, subject


def _der_to_pem(label: str, der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    header = "-----" + "BEGIN " + label + "-----\n"
    footer = "\n-----" + "END " + label + "-----\n"
    return (header + "\n".join(lines) + footer).encode("ascii")


def _make_synthetic_pkcs8_der() -> bytes:
    """Build a synthetic PKCS#8 PrivateKeyInfo DER (must be rejected by CA validator)."""
    alg_id = _der_seq(_der_oid(b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"), _der_tlv(0x05, b""))
    return _der_seq(_der_int(0), alg_id, _der_tlv(0x04, b"\x00" * 32))


def _make_synthetic_apk_v2(path: Path, cert_der: bytes) -> None:
    """Create a minimal ZIP/APK with a valid APK Signature Scheme v2 block."""
    raw_zip = path.with_suffix(".raw.apk")
    with zipfile.ZipFile(raw_zip, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
    zip_bytes = raw_zip.read_bytes()
    raw_zip.unlink()

    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    require(eocd_pos >= 0, "EOCD missing in synthetic zip")
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_pos + 16)[0]

    # Build v2 signed_data: digests(len-prefixed empty) + certs(len-prefixed [len-prefixed cert_der])
    certs_payload = struct.pack("<I", len(cert_der)) + cert_der
    signed_data = (
        struct.pack("<I", 0)
        + struct.pack("<I", len(certs_payload))
        + certs_payload
        + struct.pack("<I", 0)
    )
    signer = struct.pack("<I", len(signed_data)) + signed_data + struct.pack("<I", 0) + struct.pack("<I", 0)
    signers = struct.pack("<I", len(signer)) + signer
    v2_value = struct.pack("<I", len(signers)) + signers

    pair_body = struct.pack("<I", 0x7109871A) + v2_value
    pair = struct.pack("<Q", len(pair_body)) + pair_body
    # size_of_block excludes leading 8-byte size field, includes pairs + trailing size(8) + magic(16)
    size_of_block = len(pair) + 8 + 16
    sig_block = (
        struct.pack("<Q", size_of_block)
        + pair
        + struct.pack("<Q", size_of_block)
        + b"APK Sig Block 42"
    )

    new_cd_offset = cd_offset + len(sig_block)
    patched = bytearray(zip_bytes[:cd_offset] + sig_block + zip_bytes[cd_offset:])
    new_eocd_pos = eocd_pos + len(sig_block)
    struct.pack_into("<I", patched, new_eocd_pos + 16, new_cd_offset)
    path.write_bytes(bytes(patched))


def _make_valid_pcap_bytes() -> bytes:
    """Minimal 24-byte global little-endian PCAP header + 16-byte packet header + 4-byte payload."""
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000000, 0, 4, 4)
    return global_hdr + pkt_hdr + b"\xde\xad\xbe\xef"


# ----------------------------------------------------------------------
# Deterministic runtime-free fakes
# ----------------------------------------------------------------------

class _FakeDaemon:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.root_exec_handler: Optional[Any] = None
        self.frida_running = False
        self.frida_port: Optional[int] = None
        self.inspection: dict[str, Any] = {
            "ok": True,
            "schema": INSPECTION_STATUS_SCHEMA,
            "inspectionClean": True,
            "processesActive": False,
            "artifactsPresent": False,
            "caOverlayPresent": False,
            "restartRequired": False,
        }
        self.install_stdout = "Success\n"
        self.install_ok = True
        self.uninstall_stdout = "Success\n"
        self.uninstall_ok = True
        self.launch_ok = True
        self.fail_frida_start = False
        self.fail_frida_stop = False
        self.keep_dirty_after_stop = False

    def root_exec(self, command: str) -> dict[str, Any]:
        self.calls.append(("root_exec", command))
        if self.root_exec_handler is not None:
            out = self.root_exec_handler(command)
            if out is not None:
                return out
        return {"ok": True, "exit": 0, "stdout": "ok\n"}

    def app_install(self, path: str) -> dict[str, Any]:
        self.calls.append(("app_install", path))
        return {"ok": self.install_ok, "stdout": self.install_stdout}

    def app_uninstall(self, package: str) -> dict[str, Any]:
        self.calls.append(("app_uninstall", package))
        return {"ok": self.uninstall_ok, "stdout": self.uninstall_stdout}

    def app_launch(self, component: str) -> dict[str, Any]:
        self.calls.append(("app_launch", component))
        return {"ok": self.launch_ok, "stdout": f"Starting: Intent {{ cmp={component} }}\n"}

    def frida_start(self, port: int = 27042) -> dict[str, Any]:
        self.calls.append(("frida_start", port))
        if self.fail_frida_start:
            return {"ok": False, "error": "frida_start_failed"}
        self.frida_running = True
        self.frida_port = port
        self.inspection = {
            "ok": True,
            "schema": INSPECTION_STATUS_SCHEMA,
            "inspectionClean": False,
            "processesActive": True,
            "artifactsPresent": True,
            "caOverlayPresent": self.inspection.get("caOverlayPresent", False),
            "restartRequired": True,
        }
        return {"ok": True, "port": port}

    def frida_stop(self) -> dict[str, Any]:
        self.calls.append(("frida_stop", None))
        if self.fail_frida_stop:
            return {"ok": False, "error": "inspection_cleanup_incomplete"}
        self.frida_running = False
        if not self.keep_dirty_after_stop:
            self.inspection = {
                "ok": True,
                "schema": INSPECTION_STATUS_SCHEMA,
                "inspectionClean": False,
                "processesActive": False,
                "artifactsPresent": False,
                "caOverlayPresent": False,
                "restartRequired": True,
            }
        return {"ok": True}

    def frida_status(self) -> dict[str, Any]:
        self.calls.append(("frida_status", None))
        return {"ok": self.frida_running}

    def inspection_status(self, timeout: Optional[float] = None) -> dict[str, Any]:
        self.calls.append(("inspection_status", timeout))
        return dict(self.inspection)


class _FakeRuntime:
    def __init__(
        self,
        context: Any,
        cfg: Any,
        lease: Any,
        *,
        endpoint: str = "",
        use_colima: bool = False,
    ) -> None:
        self.context = context
        self.cfg = cfg
        self.lease = lease
        self._endpoint = endpoint
        self._use_colima = use_colima
        self.daemon = _FakeDaemon()
        self.adb_calls: list[list[str]] = []
        self.docker_exec_calls: list[list[str]] = []
        self.lifecycle_events: list[str] = []
        self.adb_handler: Optional[Any] = None
        self.frida_load_calls: list[tuple[str, str, bool, bool]] = []
        self.container_id = "a" * 64
        self.clean_inspection_on_restart = True
        self.pull_source_apk: Optional[Path] = None

    @property
    def adb_target(self) -> str:
        return f"127.0.0.1:{self.lease.host_adb_port}"

    def ensure_instance_lease(self) -> Any:
        return self.lease

    @contextmanager
    def instance_operation_lock(self, *, timeout_seconds: Optional[float] = None) -> Iterator[None]:
        yield

    def daemon_client(self, timeout: float = 10.0) -> _FakeDaemon:
        return self.daemon

    def adb(self, args: list[str], timeout: Optional[float] = None) -> dict[str, Any]:
        self.adb_calls.append(list(args))
        if self.adb_handler is not None:
            out = self.adb_handler(args)
            if out is not None:
                return out
        if args and args[0] == "pull" and len(args) >= 3 and self.pull_source_apk is not None:
            Path(args[2]).write_bytes(self.pull_source_apk.read_bytes())
            return {"ok": True, "stdout": "1 file pulled\n", "stderr": ""}
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": ""}

    def docker_exec(self, args: list[str], timeout: float = 15) -> dict[str, Any]:
        self.docker_exec_calls.append(list(args))
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": ""}

    def docker_endpoint_host(self) -> str:
        return self._endpoint

    def should_use_colima(self) -> bool:
        return self._use_colima

    def observe_runtime_envelope(self) -> dict[str, Any]:
        return {
            "schema": "dev.xenoid.runtime-envelope/v1",
            "state": "running",
            "containerId": self.container_id,
            "ownershipValid": True,
            "integrationIdentityValid": True,
            "storageValid": True,
        }

    def quiesce_owned_container(self, expected_container_id: Optional[str] = None) -> dict[str, Any]:
        self.lifecycle_events.append(f"quiesce:{expected_container_id}")
        return {"ok": True, "containerId": expected_container_id or self.container_id}

    def start_owned_container(
        self,
        expected_container_id: Optional[str] = None,
        wait: bool = True,
    ) -> dict[str, Any]:
        self.lifecycle_events.append(f"start:{expected_container_id}:wait={wait}")
        return {"ok": True, "containerId": expected_container_id or self.container_id}

    def reconcile_control_plane(self, expected_container_id: Optional[str] = None) -> dict[str, Any]:
        self.lifecycle_events.append(f"reconcile:{expected_container_id}")
        if self.clean_inspection_on_restart:
            self.daemon.inspection = {
                "ok": True,
                "schema": INSPECTION_STATUS_SCHEMA,
                "inspectionClean": True,
                "processesActive": False,
                "artifactsPresent": False,
                "caOverlayPresent": False,
                "restartRequired": False,
            }
        return {"ok": True, "transportReady": True, "controlReady": True}

    def load_frida_script(
        self,
        package: str,
        script_path: str,
        spawn: bool = False,
        oneshot: bool = False,
    ) -> dict[str, Any]:
        self.frida_load_calls.append((package, script_path, spawn, oneshot))
        return {"ok": True, "eternalized": not oneshot, "hooksProven": True}


def _make_env(tmp_dir: Path, *, backend: str = "linux-docker", endpoint: str = "", use_colima: bool = False) -> _FakeRuntime:
    project_root = tmp_dir / "project"
    (project_root / "src" / "xenoid").mkdir(parents=True, exist_ok=True)
    (project_root / "scripts").mkdir(parents=True, exist_ok=True)
    helper_src = ROOT / "scripts" / "xenoid-research-helper.sh"
    helper_dst = project_root / "scripts" / "xenoid-research-helper.sh"
    helper_dst.write_bytes(helper_src.read_bytes())
    os.chmod(helper_dst, 0o755)
    state_home = tmp_dir / "state-home"
    context, cfg, lease = initialize_instance(
        "research-dev",
        project_root=project_root,
        state_home=state_home,
        overrides={"backend": backend},
    )
    return _FakeRuntime(context, cfg, lease, endpoint=endpoint, use_colima=use_colima)


# ----------------------------------------------------------------------
# Test cases
# ----------------------------------------------------------------------

def test_static_compat_and_privacy() -> None:
    for path in OWNED_FILES:
        require(path.is_file(), f"missing owned file: {path}")
        raw = path.read_bytes()
        findings = scan_sensitive_bytes(raw)
        require(not findings, f"sensitive bytes in {path.name}: {findings}")
        text = raw.decode("utf-8")
        require(CJK_RE.search(text) is None, f"CJK text found in {path.name}")
        if path.suffix == ".py":
            tree = ast.parse(text, filename=str(path), feature_version=(3, 9))
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    for dec in node.decorator_list:
                        if isinstance(dec, ast.Call):
                            for kw in dec.keywords:
                                require(
                                    kw.arg not in ("slots", "kw_only"),
                                    f"Python 3.10+ dataclass kwarg {kw.arg} in {path.name}",
                                )

    # POSIX sh syntax validation for engine helper
    helper = ROOT / "scripts" / "xenoid-research-helper.sh"
    syntax = subprocess.run(["sh", "-n", str(helper)], capture_output=True, text=True, check=False)
    require(syntax.returncode == 0, f"sh -n failed: {syntax.stderr}")

    # Direct helper argument validation checks (runtime-free, no root required)
    bad_tag = subprocess.run(
        ["sh", str(helper), "probe", "--tag", "not-a-tag"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(bad_tag.returncode == 2, f"expected rc=2 on bad tag, got {bad_tag.returncode}")
    bad_tag_json = json.loads(bad_tag.stdout.strip())
    require(bad_tag_json["error"] == "capture_tag_invalid" and bad_tag_json["errorCode"] == "capture_tag_invalid", "bad tag errorCode")

    bad_bpf = subprocess.run(
        [
            "sh",
            str(helper),
            "capture-start",
            "--tag",
            "0123456789ab",
            "--capture-id",
            "0123456789abcdef0123456789abcdef",
            "--bpf",
            "tcp; id",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    require(bad_bpf.returncode == 2, "expected rc=2 on BPF injection")
    require(json.loads(bad_bpf.stdout.strip())["errorCode"] == "capture_bpf_invalid", "BPF injection rejected")

    bad_zero = subprocess.run(
        [
            "sh",
            str(helper),
            "shape-apply",
            "--tag",
            "0123456789ab",
            "--delay-ms",
            "010",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    require(bad_zero.returncode == 2, "expected leading-zero int rejection")
    require(json.loads(bad_zero.stdout.strip())["errorCode"] == "network_profile_delayMs_invalid", "leading-zero delay rejected")

    if os.geteuid() != 0:
        unpriv = subprocess.run(
            ["sh", str(helper), "shape-apply", "--tag", "0123456789ab", "--delay-ms", "50"],
            capture_output=True,
            text=True,
            check=False,
        )
        require(unpriv.returncode == 1, "expected non-root failure")
        require(json.loads(unpriv.stdout.strip())["errorCode"] == "host_privilege_required", "non-root errorCode")


def test_real_runtime_manager_adapter_contract() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-rm-") as tmp:
        root = Path(tmp)
        project_root = root / "project"
        (project_root / "src" / "xenoid").mkdir(parents=True, exist_ok=True)
        context, cfg, lease = initialize_instance(
            "adapter-check",
            project_root=project_root,
            state_home=root / "state-home",
            overrides={"backend": "linux-docker"},
        )
        real_manager = RuntimeManager(context, cfg, lease)
        require(
            isinstance(real_manager, ResearchRuntimeAdapter),
            "real RuntimeManager must satisfy ResearchRuntimeAdapter protocol",
        )


def test_app_lifecycle_info_and_permissions() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-app-") as tmp:
        root = Path(tmp)
        rt = _make_env(root)
        ctrl = ResearchController(rt, host_platform="Linux")

        cert_der, _ = _make_synthetic_x509_der("App Signer Test", serial=77)
        cert_sha256 = hashlib.sha256(cert_der).hexdigest()
        apk_file = root / "sample.apk"
        _make_synthetic_apk_v2(apk_file, cert_der)
        rt.pull_source_apk = apk_file

        # 1. Valid APK install: no host/staging paths leaked, staging cleaned in finally
        res = ctrl.app_install(apk_file)
        require(res["ok"] is True and res["schema"] == APP_SCHEMA, f"app_install failed: {res}")
        require(res["sha256"] == hashlib.sha256(apk_file.read_bytes()).hexdigest(), "apk sha256 mismatch")
        serialized = json.dumps(res)
        require(str(apk_file) not in serialized and "/data/local/tmp/.apk-upload-" not in serialized, "raw path leaked in app_install")
        require(any(call[0] == "shell" and call[1] == "rm" for call in rt.adb_calls), "staging cleanup missing")

        # 2. Reject non-ZIP APK, symlink APK, and Android exit-0 Failure stdout
        bad_apk = root / "not-apk.bin"
        bad_apk.write_bytes(b"NOT_A_ZIP_FILE")
        require(ctrl.app_install(bad_apk)["errorCode"] == "apk_source_invalid", "non-ZIP APK must fail")
        sym_apk = root / "link.apk"
        sym_apk.symlink_to(apk_file)
        require(ctrl.app_install(sym_apk)["errorCode"] == "apk_source_invalid", "symlink APK must fail")

        rt.daemon.install_stdout = "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]\n"
        fail_res = ctrl.app_install(apk_file)
        require(fail_res["ok"] is False and fail_res["errorCode"] == "apk_install_failed", "Failure stdout must fail")
        rt.daemon.install_stdout = "Success\n"

        # 3. Protected control package rejected across mutators and info
        for fn in (
            lambda: ctrl.app_uninstall(PROTECTED_CONTROL_PACKAGE),
            lambda: ctrl.app_stop(PROTECTED_CONTROL_PACKAGE),
            lambda: ctrl.app_clear(PROTECTED_CONTROL_PACKAGE),
            lambda: ctrl.app_info(PROTECTED_CONTROL_PACKAGE),
            lambda: ctrl.app_grant(PROTECTED_CONTROL_PACKAGE, "android.permission.CAMERA"),
            lambda: ctrl.app_revoke(PROTECTED_CONTROL_PACKAGE, "android.permission.CAMERA"),
        ):
            out = fn()
            require(out["ok"] is False and out["errorCode"] == "protected_package", f"protected package allowed: {out}")

        # 4. app_list structured metadata hides control daemon and marks disabled apps
        def _root_handler(cmd: str) -> Optional[dict[str, Any]]:
            if "pm list packages -U" in cmd:
                return {
                    "ok": True,
                    "stdout": (
                        "package:com.example.alpha uid:10120\n"
                        f"package:{PROTECTED_CONTROL_PACKAGE} uid:10099\n"
                        "package:com.example.beta uid:10121\n"
                        "---DISABLED---\n"
                        "package:com.example.beta\n"
                        "---VERSIONS---\n"
                        "com.example.alpha|42|2.1.0\n"
                        "com.example.beta|7|0.7.0\n"
                    ),
                }
            if "dumpsys package com.example.alpha" in cmd:
                return {
                    "ok": True,
                    "stdout": (
                        "package:/data/app/~~abc/com.example.alpha/base.apk\n"
                        "---DUMPSYS---\n"
                        "Activity Resolver Table:\n"
                        "  Non-Data Actions:\n"
                        "      android.intent.action.MAIN:\n"
                        "        deadbeef com.example.alpha/.MainActivity filter 123\n"
                        "        cafebabe com.example.alpha/.SettingsActivity filter 456\n"
                        "Packages:\n"
                        "  Package [com.example.alpha] (1234):\n"
                        "    userId=10120\n"
                        "    codePath=/data/app/~~abc/com.example.alpha\n"
                        "    versionCode=42 minSdk=26 targetSdk=33\n"
                        "    versionName=2.1.0\n"
                        "    dataDir=/data/user/0/com.example.alpha\n"
                        "    User 0: ceDataInode=1 installed=true hidden=false enabled=0\n"
                        "    requested permissions:\n"
                        "      android.permission.INTERNET\n"
                        "      android.permission.CAMERA\n"
                        "    install permissions:\n"
                        "      android.permission.INTERNET: granted=true\n"
                        "    runtime permissions:\n"
                        "      android.permission.CAMERA: granted=false, flags=[ USER_SET ]\n"
                    ),
                }
            if "dumpsys package com.example.missing" in cmd:
                return {"ok": True, "stdout": "---DUMPSYS---\nUnable to find package: com.example.missing\n"}
            if "stat -c %s" in cmd and "/data/app/~~abc/com.example.alpha/base.apk" in cmd:
                return {"ok": True, "stdout": f"{apk_file.stat().st_size}\n"}
            if cmd.startswith("pm grant --user 0 com.example.alpha android.permission.CAMERA"):
                return {"ok": True, "stdout": ""}
            if cmd.startswith("pm revoke --user 0 com.example.alpha android.permission.CAMERA"):
                return {"ok": True, "stdout": ""}
            if "android.permission.FAKE_BAD" in cmd:
                return {"ok": True, "stdout": "Exception occurred while executing 'grant': Unknown permission: android.permission.FAKE_BAD\n"}
            if "resolve-activity" in cmd:
                return {"ok": True, "stdout": "priority=0 preferredOrder=0\ncom.example.alpha/.MainActivity\n"}
            if cmd.startswith("pm clear --user 0"):
                return {"ok": True, "stdout": "Success\n"}
            if cmd.startswith("pidof com.example.alpha"):
                return {"ok": True, "stdout": ""}
            return None

        rt.daemon.root_exec_handler = _root_handler

        listed = ctrl.app_list(scope="third-party")
        require(listed["ok"] is True and listed["count"] == 2, f"unexpected app_list: {listed}")
        by_pkg = {p["package"]: p for p in listed["packages"]}
        require(PROTECTED_CONTROL_PACKAGE not in by_pkg, "daemon leaked in app_list")
        require(by_pkg["com.example.alpha"]["versionCode"] == 42 and by_pkg["com.example.alpha"]["enabled"] is True, "alpha metadata mismatch")
        require(by_pkg["com.example.beta"]["enabled"] is False and by_pkg["com.example.beta"]["versionName"] == "0.7.0", "beta metadata mismatch")

        # 5. app_info extracts permissions, activities, dataDir, targetSdk, and APK v2 signer SHA-256
        info = ctrl.app_info("com.example.alpha")
        require(info["ok"] is True and info["action"] == "info", f"app_info failed: {info}")
        require(info["uid"] == 10120 and info["targetSdk"] == 33 and info["versionCode"] == 42, "app_info sdk/version mismatch")
        require(info["dataDir"] == "/data/user/0/com.example.alpha", "app_info dataDir mismatch")
        require(info["activities"] == ["com.example.alpha/.MainActivity", "com.example.alpha/.SettingsActivity"], f"activities mismatch: {info['activities']}")
        require("android.permission.INTERNET" in info["permissions"]["granted"], "install perm missing")
        require(info["permissions"]["runtime"] == [{"name": "android.permission.CAMERA", "granted": False}], "runtime perm mismatch")
        require(cert_sha256 in info["signingCertSha256"], f"APK v2 signing cert SHA-256 not extracted: {info}")

        missing_info = ctrl.app_info("com.example.missing")
        require(missing_info["ok"] is False and missing_info["errorCode"] == "package_not_found", "missing pkg must fail")

        # 6. app_grant / app_revoke + validation + text-only error detection
        granted = ctrl.app_grant("com.example.alpha", "android.permission.CAMERA")
        require(granted["ok"] is True and granted["action"] == "grant" and granted["granted"] is True, f"grant failed: {granted}")
        revoked = ctrl.app_revoke("com.example.alpha", "android.permission.CAMERA")
        require(revoked["ok"] is True and revoked["action"] == "revoke" and revoked["granted"] is False, f"revoke failed: {revoked}")
        bad_perm = ctrl.app_grant("com.example.alpha", "android.permission.CAMERA; id")
        require(bad_perm["ok"] is False and bad_perm["errorCode"] == "invalid_permission", "invalid permission accepted")
        unknown_perm = ctrl.app_grant("com.example.alpha", "android.permission.FAKE_BAD")
        require(unknown_perm["ok"] is False and unknown_perm["errorCode"] == "app_grant_failed", "Unknown permission stdout must fail")

        # 7. app_start, app_stop, app_clear, app_uninstall
        started = ctrl.app_start("com.example.alpha")
        require(started["ok"] is True and started["component"] == "com.example.alpha/.MainActivity", f"start failed: {started}")
        stopped = ctrl.app_stop("com.example.alpha")
        require(stopped["ok"] is True and stopped["stopped"] is True, f"stop failed: {stopped}")
        cleared = ctrl.app_clear("com.example.alpha")
        require(cleared["ok"] is True and cleared["cleared"] is True, f"clear failed: {cleared}")
        uninstalled = ctrl.app_uninstall("com.example.alpha")
        require(uninstalled["ok"] is True, f"uninstall failed: {uninstalled}")


def test_logcat_bounded_ring() -> None:
    ring = LogcatRingBuffer(max_lines=3, max_bytes=1024)
    lines = [
        "12-06 10:00:00.001  1001  1002 I MyTag: msg-1",
        "12-06 10:00:00.002  1001  1002 W MyTag: X-Xenoid-Token: 0123456789abcdef0123456789abcdef",
        "12-06 10:00:00.003  1001  1002 E MyTag: msg-3",
        "12-06 10:00:00.004  1001  1002 D MyTag: msg-4",
    ]
    stats = ring.append_lines(lines)
    require(stats["lineCount"] == 3 and stats["droppedLines"] == 1 and stats["totalIngested"] == 4, f"ring stats mismatch: {stats}")
    snap = ring.snapshot()
    require(snap["entries"][0]["message"] == "X-Xenoid-Token: [REDACTED]", f"token not redacted in ring: {snap['entries'][0]}")
    require(snap["byteCount"] <= 1024, "ring exceeded byte ceiling")

    with tempfile.TemporaryDirectory(prefix="xenoid-research-log-") as tmp:
        rt = _make_env(Path(tmp))
        rt.adb_handler = lambda args: (
            {"ok": True, "stdout": "\n".join(lines) + "\n", "stderr": ""}
            if args and args[0] == "logcat" and "-d" in args
            else {"ok": True, "stdout": "", "stderr": ""}
        )
        ctrl = ResearchController(rt, host_platform="Linux", logcat_ring_lines=3, logcat_ring_bytes=1024)
        read_res = ctrl.logcat_read(tag="MyTag", min_level="D", lines=10, max_bytes=4096)
        require(read_res["ok"] is True and read_res["schema"] == LOGCAT_SCHEMA and read_res["count"] == 4, f"logcat_read failed: {read_res}")
        require(ctrl.logcat_ring_snapshot()["lineCount"] == 3, "controller ring bound violated")
        clr = ctrl.logcat_clear()
        require(clr["ok"] is True and clr["ring"]["lineCount"] == 0, "logcat_clear failed")


def test_ports_forward_reverse_reconcile_and_jdwp() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-ports-") as tmp:
        rt = _make_env(Path(tmp))
        ctrl = ResearchController(rt, host_platform="Linux")

        # 1. Fast read-only no-op on absent desired state (0 ADB calls, state dir NOT created)
        rec_empty = ctrl.port_forward_reconcile()
        require(
            rec_empty["ok"] is True
            and rec_empty["skipped"] is True
            and rec_empty["reason"] == "no_desired_state"
            and len(rt.adb_calls) == 0
            and not ctrl.research_state_dir.exists(),
            f"port_forward_reconcile must be fast read-only no-op when absent: {rec_empty}",
        )

        # 2. Control-plane collision guards for forward AND reverse
        require(ctrl.port_forward_add(rt.lease.host_adb_port, "tcp:9000")["errorCode"] == "port_collision", "host_adb_port collision")
        require(ctrl.port_forward_add(rt.lease.host_daemon_port, "tcp:9000")["errorCode"] == "port_collision", "host_daemon_port collision")
        require(ctrl.port_forward_add(9100, f"tcp:{rt.lease.android_daemon_port}")["errorCode"] == "port_collision", "guest daemon port collision")
        require(ctrl.port_forward_add(9100, f"tcp:{rt.lease.rootd_port}")["errorCode"] == "port_collision", "guest rootd port collision")

        require(ctrl.port_reverse_add(rt.lease.android_daemon_port, 9001)["errorCode"] == "port_collision", "reverse guest daemon collision")
        require(ctrl.port_reverse_add(rt.lease.rootd_port, 9001)["errorCode"] == "port_collision", "reverse guest rootd collision")
        require(ctrl.port_reverse_add(9200, rt.lease.host_adb_port)["errorCode"] == "port_collision", "reverse host_adb_port collision")
        require(ctrl.port_reverse_add(9200, rt.lease.host_daemon_port)["errorCode"] == "port_collision", "reverse host_daemon_port collision")

        # 3. Add forward & reverse via direct and unified APIs
        fwd1 = ctrl.port_forward_add(9101, "tcp:8080")
        require(fwd1["ok"] is True and fwd1["direction"] == "forward", f"forward add failed: {fwd1}")
        require(ctrl.port_forward_add(9101, "tcp:8081")["errorCode"] == "port_already_forwarded", "duplicate forward allowed")
        fwd1_rebind = ctrl.port_rule_add("forward", 9101, 8081, rebind=True)
        require(fwd1_rebind["ok"] is True and fwd1_rebind["rule"]["remoteSpec"] == "tcp:8081", "unified forward rebind failed")

        rev1 = ctrl.port_reverse_add(9201, 8443)
        require(rev1["ok"] is True and rev1["direction"] == "reverse", f"reverse add failed: {rev1}")
        require(ctrl.port_reverse_add(9201, 8444)["errorCode"] == "port_already_reversed", "duplicate reverse allowed")
        rev1_rebind = ctrl.port_rule_add("reverse", 9201, "tcp:8444", rebind=True)
        require(rev1_rebind["ok"] is True and rev1_rebind["rule"]["hostPort"] == 8444, "unified reverse rebind failed")
        require(ctrl.port_rule_add("invalid", 9999, 9999)["errorCode"] == "port_direction_invalid", "bad direction allowed")

        # 4. List both forward + reverse live & persisted, filtering reserved ports
        def _adb_ports(args: list[str]) -> Optional[dict[str, Any]]:
            if args == ["forward", "--list"]:
                return {
                    "ok": True,
                    "stdout": (
                        f"{rt.adb_target} tcp:{rt.lease.host_daemon_port} tcp:{rt.lease.android_daemon_port}\n"
                        f"{rt.adb_target} tcp:9101 tcp:8081\n"
                    ),
                }
            if args == ["reverse", "--list"]:
                return {
                    "ok": True,
                    "stdout": (
                        f"(reverse) tcp:{rt.lease.android_daemon_port} tcp:9999\n"
                        "(reverse) tcp:9201 tcp:8444\n"
                    ),
                }
            if args == ["jdwp"]:
                return {"ok": True, "stdout": "4200\n4201\n"}
            return None

        rt.adb_handler = _adb_ports
        listed = ctrl.port_forward_list()
        require(listed["ok"] is True and len(listed["persisted"]) == 1 and len(listed["persistedReverse"]) == 1, f"port list mismatch: {listed}")
        require(len(listed["live"]) == 1 and listed["live"][0]["localSpec"] == "tcp:9101", "reserved host port leaked in forward list")
        require(len(listed["liveReverse"]) == 1 and listed["liveReverse"][0]["remoteSpec"] == "tcp:9201", "reserved guest port leaked in reverse list")
        rev_only = ctrl.port_reverse_list()
        require(rev_only["ok"] is True and len(rev_only["persisted"]) == 1 and len(rev_only["live"]) == 1, "port_reverse_list mismatch")

        # 5. Reconcile applies both forward and reverse rules
        rt.adb_calls.clear()
        rec = ctrl.port_forward_reconcile()
        require(
            rec["ok"] is True
            and rec["skipped"] is False
            and rec["appliedForwardCount"] == 1
            and rec["appliedReverseCount"] == 1
            and rec["appliedCount"] == 2,
            f"reconcile failed: {rec}",
        )
        require(["forward", "tcp:9101", "tcp:8081"] in rt.adb_calls, "forward not reconciled")
        require(["reverse", "tcp:9201", "tcp:8444"] in rt.adb_calls, "reverse not reconciled")

        # 6. JDWP list, attach, daemon protection, port collision, detach
        rt.daemon.root_exec_handler = lambda cmd: (
            {
                "ok": True,
                "stdout": (
                    "PID UID NAME\n"
                    f"4200 10099 {PROTECTED_CONTROL_PACKAGE}\n"
                    "4201 10120 com.example.debugapp\n"
                    "4202 10121 com.example.releaseapp\n"
                ),
            }
            if "ps -A" in cmd
            else {"ok": True, "stdout": ""}
        )
        jdwp_listed = ctrl.jdwp_list()
        require(jdwp_listed["ok"] is True and jdwp_listed["count"] == 1 and jdwp_listed["processes"][0]["pid"] == 4201, f"jdwp_list failed: {jdwp_listed}")
        require(ctrl.jdwp_attach(4200, local_port=9300)["errorCode"] == "protected_package", "JDWP allowed on control daemon PID")
        require(ctrl.jdwp_attach(PROTECTED_CONTROL_PACKAGE, local_port=9300)["errorCode"] == "protected_package", "JDWP allowed on control daemon pkg")
        require(ctrl.jdwp_attach(4202, local_port=9300)["errorCode"] == "jdwp_pid_not_debuggable", "non-debuggable PID allowed")
        require(ctrl.jdwp_attach(4201, local_port=9101)["errorCode"] == "port_already_forwarded", "JDWP collided with forward port")
        attached = ctrl.jdwp_attach("com.example.debugapp", local_port=9300, wait_for_debugger=True)
        require(attached["ok"] is True and attached["pid"] == 4201 and attached["connectSpec"] == "127.0.0.1:9300", f"jdwp_attach failed: {attached}")
        require(ctrl.port_forward_add(9300, "tcp:9999")["errorCode"] == "port_collision", "forward collided with active JDWP port")
        detached = ctrl.jdwp_detach(session_id=attached["sessionId"])
        require(detached["ok"] is True and detached["detachedCount"] == 1, f"jdwp_detach failed: {detached}")

        # 7. Clear removes both forward and reverse rules cleanly
        cleared = ctrl.port_forward_clear(include_reverse=True)
        require(cleared["ok"] is True and cleared["removedForwardCount"] == 1 and cleared["removedReverseCount"] == 1, f"clear failed: {cleared}")
        # After clearing, reconcile is fast no-op again
        rt.adb_calls.clear()
        rec_after = ctrl.port_forward_reconcile()
        require(rec_after["ok"] is True and rec_after["skipped"] is True and len(rt.adb_calls) == 0, "reconcile not no-op after clear")

        # 8. Tampered state file mode fails closed
        pf_file = ctrl.research_state_dir / "port-forwards.json"
        os.chmod(pf_file, 0o644)
        tampered = ctrl.port_forward_reconcile()
        require(tampered["ok"] is False and tampered["errorCode"] == "private_file_mode_invalid", f"0644 state not rejected: {tampered}")


def test_host_only_capture_and_network_shaping_and_macos_capabilities() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-net-") as tmp:
        root = Path(tmp)
        rt = _make_env(root, backend="linux-docker")
        pcap_bytes = _make_valid_pcap_bytes()
        pcap_sha = hashlib.sha256(pcap_bytes).hexdigest()
        engine_calls: list[list[str]] = []
        active_cap_id = {"id": ""}
        corrupt_stream = {"enabled": False}

        def _fake_engine(argv: Sequence[str], script: Optional[bytes], timeout: float, binary_stdout: bool) -> subprocess.CompletedProcess:
            engine_calls.append(list(argv))
            require(script is not None and b"cmd_capture_start" in script, "helper script not passed on stdin")
            # Subcommand follows "--"
            idx = list(argv).index("--")
            sub_args = list(argv)[idx + 1 :]
            sub = sub_args[0]
            tag = rt.lease.resource_tag
            if sub == "capture-start":
                cap_id = sub_args[sub_args.index("--capture-id") + 1]
                active_cap_id["id"] = cap_id
                out = json.dumps({
                    "ok": True,
                    "schema": CAPTURE_SCHEMA,
                    "state": "running",
                    "captureId": cap_id,
                    "tag": tag,
                    "interface": f"xph{tag}",
                    "interfaceKind": "host_veth",
                    "pid": 12345,
                    "bpf": "tcp port 443",
                    "maxMb": 16,
                    "durationSec": 30,
                    "startedAt": 1700000000,
                    "guestFootprint": False,
                }).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, out, b"")
            if sub == "capture-stop":
                cap_id = active_cap_id["id"]
                out = json.dumps({
                    "ok": True,
                    "schema": CAPTURE_SCHEMA,
                    "state": "stopped",
                    "stopped": True,
                    "captureId": cap_id,
                    "tag": tag,
                    "interface": f"xph{tag}",
                    "interfaceKind": "host_veth",
                    "bytes": len(pcap_bytes),
                    "sha256": pcap_sha,
                    "maxMb": 16,
                    "durationSec": 30,
                    "enginePath": f"/run/xenoid/research/pcap/{tag}.{cap_id}.pcap",
                    "purged": False,
                    "guestFootprint": False,
                }).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, out, b"")
            if sub == "capture-stream":
                payload = b"CORRUPT_DATA_NOT_PCAP_HEADER_1234567890" if corrupt_stream["enabled"] else pcap_bytes
                return subprocess.CompletedProcess(argv, 0, payload, b"")
            if sub == "capture-purge":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    json.dumps({"ok": True, "schema": CAPTURE_SCHEMA, "tag": tag, "purged": True}).encode("utf-8"),
                    b"",
                )
            if sub == "shape-apply":
                prof = sub_args[sub_args.index("--profile") + 1]
                out = json.dumps({
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "tag": tag,
                    "interface": f"xph{tag}",
                    "interfaceKind": "host_veth",
                    "cleared": prof == "normal",
                    "qdiscs": ["netem", "tbf"] if prof != "normal" else [],
                    "profile": {"name": prof},
                }).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, out, b"")
            if sub == "shape-clear":
                out = json.dumps({
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "tag": tag,
                    "interface": f"xph{tag}",
                    "interfaceKind": "host_veth",
                    "cleared": True,
                    "qdiscs": [],
                    "profile": {"name": "normal"},
                }).encode("utf-8")
                return subprocess.CompletedProcess(argv, 0, out, b"")
            raise AssertionError(f"unexpected engine subcommand: {sub_args}")

        ctrl = ResearchController(rt, engine_runner=_fake_engine, host_platform="Linux")

        # 1. Foreign interface, BPF injection, and bad bounds rejected BEFORE engine invocation
        require(ctrl.capture_start(interface="eth0")["errorCode"] == "interface_not_owned", "eth0 must be rejected")
        require(ctrl.capture_start(interface="docker0")["errorCode"] == "interface_not_owned", "docker0 must be rejected")
        require(ctrl.capture_start(bpf="tcp; rm -rf /")["errorCode"] == "capture_bpf_invalid", "BPF shell metachar rejected")
        require(ctrl.capture_start(bpf="-w /tmp/evil")["errorCode"] == "capture_bpf_invalid", "BPF flag rejected")
        require(ctrl.capture_start(duration_sec=0)["errorCode"] == "capture_duration_invalid", "duration=0 rejected")
        require(ctrl.capture_start(duration_sec=3601)["errorCode"] == "capture_duration_invalid", "duration>3600 rejected")
        require(ctrl.capture_start(max_mb=0)["errorCode"] == "capture_max_mb_invalid", "max_mb=0 rejected")
        require(ctrl.capture_start(max_mb=513)["errorCode"] == "capture_max_mb_invalid", "max_mb>512 rejected")
        require(len(engine_calls) == 0, "rejected inputs must not invoke engine")

        # 2. Valid capture start + stop + atomic PCAP output verification + ZERO guest footprint
        started = ctrl.capture_start(duration_sec=30, max_mb=16, bpf="tcp port 443")
        require(started["ok"] is True and started["guestFootprint"] is False, f"capture_start failed: {started}")

        # Corrupt transfer fails closed and does NOT write destination file
        out_bad = root / "bad.pcap"
        corrupt_stream["enabled"] = True
        bad_stop = ctrl.capture_stop(out_path=out_bad)
        require(bad_stop["ok"] is False and bad_stop["errorCode"] == "capture_transfer_integrity_failed", f"corrupt transfer accepted: {bad_stop}")
        require(not out_bad.exists(), "corrupt PCAP must not be written to destination")

        # Refuses symlink destination
        sym_dest = root / "sym.pcap"
        sym_dest.symlink_to(root / "target.pcap")
        corrupt_stream["enabled"] = False
        require(ctrl.capture_stop(out_path=sym_dest)["errorCode"] == "capture_output_unsafe", "symlink PCAP output allowed")

        # Valid atomic transfer + engine purge + file metadata
        out_pcap = root / "capture.pcap"
        stopped = ctrl.capture_stop(out_path=out_pcap, purge_engine=True)
        require(stopped["ok"] is True and stopped["guestFootprint"] is False and stopped["purged"] is True, f"capture_stop failed: {stopped}")
        require(out_pcap.read_bytes() == pcap_bytes, "written PCAP bytes mismatch")
        require(stat.S_IMODE(out_pcap.stat().st_mode) == 0o600, "PCAP file mode must be 0600")
        require(stopped["file"]["sha256"] == pcap_sha and stopped["file"]["bytes"] == len(pcap_bytes), "file metadata mismatch")
        require(len(rt.adb_calls) == 0 and len(rt.docker_exec_calls) == 0 and len(rt.daemon.calls) == 0, "capture touched guest!")

        # 3. Network shaping: fast read-only no-op when absent
        engine_calls.clear()
        rec_shape_empty = ctrl.network_shape_reconcile()
        require(
            rec_shape_empty["ok"] is True
            and rec_shape_empty["skipped"] is True
            and rec_shape_empty["reason"] == "no_desired_state"
            and len(engine_calls) == 0,
            f"network_shape_reconcile must be no-op when absent: {rec_shape_empty}",
        )

        # Validation edge cases
        require(ctrl.network_shape_apply("custom", delay_ms=0, jitter_ms=10)["errorCode"] == "network_profile_jitter_requires_delay", "jitter without delay allowed")
        require(ctrl.network_shape_apply("custom", loss_pct=101.0)["errorCode"] == "network_profile_lossPct_invalid", "loss > 100 allowed")
        require(ctrl.network_shape_apply("lte", interface="eth0")["errorCode"] == "interface_not_owned", "foreign iface allowed in shaping")

        # Apply preset -> reconcile re-applies -> clear -> reconcile is fast no-op
        applied = ctrl.network_shape_apply("lte-poor", interface="host_veth")
        require(applied["ok"] is True and applied["qdiscs"] == ["netem", "tbf"], f"shape apply failed: {applied}")
        engine_calls.clear()
        reconciled = ctrl.network_shape_reconcile()
        require(reconciled["ok"] is True and reconciled["applied"] is True and len(engine_calls) == 1, f"shape reconcile failed: {reconciled}")
        require("--interface" in engine_calls[0] and "host_veth" in engine_calls[0], "reconcile lost persisted interfaceSpec")

        cleared = ctrl.network_shape_clear()
        require(cleared["ok"] is True and cleared["cleared"] is True, f"shape clear failed: {cleared}")
        engine_calls.clear()
        rec_normal = ctrl.network_shape_reconcile()
        require(rec_normal["ok"] is True and rec_normal["skipped"] is True and len(engine_calls) == 0, "reconcile not no-op on normal profile")
        require(len(rt.adb_calls) == 0 and len(rt.docker_exec_calls) == 0 and len(rt.daemon.calls) == 0, "shaping touched guest!")

        # 4. Explicit macOS VM & remote tcp:// capability errors
        rt_darwin_nocolima = _make_env(root / "mac1", backend="linux-docker", endpoint="", use_colima=False)
        ctrl_mac1 = ResearchController(rt_darwin_nocolima, engine_runner=_fake_engine, host_platform="Darwin")
        mac_err = ctrl_mac1.capture_start()
        require(mac_err["ok"] is False and mac_err["errorCode"] == "macos_vm_capability_unavailable", f"expected macOS capability error: {mac_err}")

        rt_darwin_colima = _make_env(root / "mac2", backend="colima-docker", endpoint="", use_colima=True)
        ctrl_mac2 = ResearchController(
            rt_darwin_colima,
            engine_runner=lambda argv, s, t, b: subprocess.CompletedProcess(argv, 1, b"", b"sudo: a password is required\n"),
            host_platform="Darwin",
        )
        mac_priv_err = ctrl_mac2.network_shape_apply("lte")
        require(mac_priv_err["ok"] is False and mac_priv_err["errorCode"] == "macos_vm_privilege_required", f"expected macOS VM privilege error: {mac_priv_err}")

        rt_tcp = _make_env(root / "tcp", backend="linux-docker", endpoint="tcp://192.0.2.10:2375", use_colima=False)
        ctrl_tcp = ResearchController(rt_tcp, engine_runner=_fake_engine, host_platform="Linux")
        require(ctrl_tcp.capture_start()["errorCode"] == "engine_host_transport_unsupported", "tcp:// engine must fail closed")


def test_reversible_system_ca_and_private_key_rejection() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-ca-") as tmp:
        root = Path(tmp)
        rt = _make_env(root)
        ctrl = ResearchController(rt, host_platform="Linux")

        cert1_der, subj_der = _make_synthetic_x509_der("Xenoid Lab CA", serial=1)
        cert2_der, _ = _make_synthetic_x509_der("Xenoid Lab CA", serial=2)
        expected_hash = f"{int.from_bytes(hashlib.md5(subj_der).digest()[:4], 'little'):08x}"

        # 1. Verify subject_hash_old + canonical PEM
        pem1 = _der_to_pem("CERTIFICATE", cert1_der)
        parsed1 = parse_and_validate_ca_certificate(pem1)
        require(parsed1.subject_hash_old == expected_hash and parsed1.default_filename == f"{expected_hash}.0", "subject hash mismatch")

        # 2. Reject PEM private key, combined cert+key PEM, and raw DER PKCS#8 private key (ZERO guest transfers!)
        key_label = "PRI" + "VATE KEY"
        key_pem = _der_to_pem(key_label, _make_synthetic_pkcs8_der())
        key_file = root / "secret.key"
        key_file.write_bytes(key_pem)
        r_key = ctrl.ca_install(key_file)
        require(r_key["ok"] is False and r_key["errorCode"] == "ca_private_key_rejected", f"PEM private key not rejected: {r_key}")

        combined_file = root / "mitm-combined.pem"
        combined_file.write_bytes(pem1 + b"\n" + key_pem)
        r_comb = ctrl.ca_install(combined_file)
        require(r_comb["ok"] is False and r_comb["errorCode"] == "ca_private_key_rejected", f"combined cert+key not rejected: {r_comb}")

        der_key_file = root / "pkcs8.der"
        der_key_file.write_bytes(_make_synthetic_pkcs8_der())
        r_der_key = ctrl.ca_install(der_key_file)
        require(r_der_key["ok"] is False and r_der_key["errorCode"] == "ca_cert_invalid", f"DER PKCS#8 key not rejected: {r_der_key}")
        require(len(rt.adb_calls) == 0 and len(rt.daemon.calls) == 0, "private key rejection must never touch guest")

        # 3. Install two CAs sharing subject hash -> .0 and .1, verify snapshot & rollback
        stock_manifest = "f" * 64
        rollback_manifest = {"val": stock_manifest}

        def _ca_root_handler(cmd: str) -> Optional[dict[str, Any]]:
            if "xenoid-inspection-ca" in cmd and "mount -t tmpfs" in cmd:
                # Extract fname argument from script
                m = re.search(r"fname=([0-9a-f]{8}\.[0-9]|'[0-9a-f]{8}\.[0-9]')", cmd)
                fname = m.group(1).strip("'") if m else f"{expected_hash}.0"
                rt.daemon.inspection["caOverlayPresent"] = True
                rt.daemon.inspection["restartRequired"] = True
                rt.daemon.inspection["inspectionClean"] = False
                return {"ok": True, "stdout": f"OK|/apex/com.android.conscrypt/cacerts|142|{stock_manifest}|{fname}|1\n"}
            if "umount" in cmd and "actual_manifest=" in cmd:
                rt.daemon.inspection["caOverlayPresent"] = False
                return {"ok": True, "stdout": f"OK|/apex/com.android.conscrypt/cacerts|2|{rollback_manifest['val']}|{stock_manifest}\n"}
            return {"ok": True, "stdout": "ok\n"}

        rt.daemon.root_exec_handler = _ca_root_handler

        c1_path = root / "ca1.pem"
        c1_path.write_bytes(pem1)
        c2_path = root / "ca2.der"
        c2_path.write_bytes(cert2_der)

        ins1 = ctrl.ca_install(c1_path)
        require(ins1["ok"] is True and ins1["filename"] == f"{expected_hash}.0" and ins1["overlayMounted"] is True, f"ca_install #1 failed: {ins1}")
        ins1_dup = ctrl.ca_install(c1_path)
        require(ins1_dup["ok"] is True and ins1_dup["alreadyInstalled"] is True, "duplicate CA install not idempotent")
        ins2 = ctrl.ca_install(c2_path)
        require(ins2["ok"] is True and ins2["filename"] == f"{expected_hash}.1", f"ca_install #2 collision suffix failed: {ins2}")

        listed = ctrl.ca_list()
        require(listed["ok"] is True and len(listed["installedCerts"]) == 2 and listed["overlayMounted"] is True, f"ca_list mismatch: {listed}")

        # Remove second cert (overlay remains for first cert)
        rem2 = ctrl.ca_remove(ins2["certId"])
        require(rem2["ok"] is True and rem2["remainingCount"] == 1 and rem2["overlayRolledBack"] is False, f"ca_remove #2 failed: {rem2}")

        # Snapshot mismatch during rollback fails closed
        rollback_manifest["val"] = "0" * 64
        bad_rb = ctrl.ca_rollback()
        require(bad_rb["ok"] is False and bad_rb["errorCode"] == "ca_snapshot_mismatch", f"snapshot mismatch not caught: {bad_rb}")

        # Valid rollback via removing last cert
        rollback_manifest["val"] = stock_manifest
        rem1 = ctrl.ca_remove(ins1["certId"], rollback_if_empty=True)
        require(rem1["ok"] is True and rem1["overlayRolledBack"] is True and rem1["snapshotVerified"] is True, f"auto-rollback failed: {rem1}")


def test_stealth_frida_guaranteed_cleanup_restart_and_reconcile_host() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-research-frida-") as tmp:
        root = Path(tmp)
        rt = _make_env(root)
        ctrl = ResearchController(rt, host_platform="Linux")

        # 1. Fast read-only no-op on reconcile_inspection_host when clean/absent
        rec0 = ctrl.reconcile_inspection_host()
        require(
            rec0["ok"] is True
            and rec0["skipped"] is True
            and rec0["reason"] == "no_desired_state"
            and len(rt.adb_calls) == 0
            and len(rt.daemon.calls) == 0
            and not ctrl.research_state_dir.exists(),
            f"reconcile_inspection_host must be fast no-op when absent: {rec0}",
        )

        # 2. Opt-in strictly required (zero normal startup Frida)
        no_opt = ctrl.frida_session_start()
        require(no_opt["ok"] is False and no_opt["errorCode"] == "frida_opt_in_required", "Frida started without opt_in=True")
        require(len(rt.daemon.calls) == 0 and len(rt.adb_calls) == 0, "non-opt-in start must not touch runtime")

        # 3. Private mode check fails closed if guest token or su check fails
        rt.daemon.root_exec_handler = lambda cmd: {"ok": False, "errorCode": "rootd_command_failed"} if "daemon.token" in cmd else {"ok": True, "stdout": "ok\n"}
        bad_modes = ctrl.frida_session_start(opt_in=True)
        require(bad_modes["ok"] is False and bad_modes["errorCode"] == "rootd_command_failed", "guest mode failure not enforced")
        rt.daemon.root_exec_handler = None

        # 4. Prepare synthetic ELF server binary + valid JS script + generated host script
        elf_bin = root / "frida-server-arm64"
        elf_bin.write_bytes(b"\x7fELF" + b"\x00" * 64)
        bad_bin = root / "not-elf"
        bad_bin.write_bytes(b"MZ_NOT_ELF")
        require(ctrl.frida_session_start(opt_in=True, server_binary_path=bad_bin)["errorCode"] == "frida_binary_invalid", "non-ELF binary accepted")

        # Reset failed_needs_cleanup state from non-ELF check (actually failed_needs_cleanup is set in frida-session.json!)
        clean_after_fail = ctrl.frida_session_cleanup_and_restart()
        require(clean_after_fail["ok"] is True and clean_after_fail["runtimeRestarted"] is True, f"cleanup after failed start failed: {clean_after_fail}")
        rt.lifecycle_events.clear()

        js_script = root / "probe.js"
        js_script.write_text("console.log('probe');\n", encoding="utf-8")
        gen_dir = rt.context.state_root / "frida"
        gen_dir.mkdir(parents=True, exist_ok=True)
        gen_script = gen_dir / "generated-session.js"
        gen_script.write_text("console.log('generated');\n", encoding="utf-8")

        # 5. Context manager ALWAYS cleans up + restarts complete runtime even when user code throws!
        raised = False
        try:
            with ctrl.stealth_frida_session(
                opt_in=True,
                server_binary_path=elf_bin,
                random_port=True,
                scripts=[js_script],
                reason="bounded-test",
            ) as sess:
                require(sess["ok"] is True and sess["cleanupRequired"] is True, f"session start invalid: {sess}")
                # Verify recorded state on disk is 0600 and contains binary + script digests
                sess_path = ctrl.research_state_dir / "frida-session.json"
                require(stat.S_IMODE(sess_path.stat().st_mode) == 0o600, "frida-session.json mode not 0600")
                persisted = json.loads(sess_path.read_text(encoding="utf-8"))
                require(len(persisted["deployedBinaries"]) == 1 and len(persisted["deployedScripts"]) == 1, "deployed artifacts not recorded")

                # Attach a generated script inside the session
                att = ctrl.frida_session_attach("com.example.target", gen_script, spawn=True)
                require(att["ok"] is True and att["package"] == "com.example.target", f"attach failed: {att}")
                raise RuntimeError("simulated analysis failure")
        except RuntimeError as exc:
            raised = str(exc) == "simulated analysis failure"

        require(raised, "user exception must propagate after cleanup")
        require(not gen_script.exists(), "host generated-*.js script not deleted during cleanup")
        require(
            any(e.startswith("quiesce:") for e in rt.lifecycle_events)
            and any(e.startswith("start:") for e in rt.lifecycle_events)
            and any(e.startswith("reconcile:") for e in rt.lifecycle_events),
            f"complete runtime restart did not execute: {rt.lifecycle_events}",
        )
        post_status = ctrl.frida_session_status()
        require(post_status["active"] is False and post_status["session"]["state"] == "cleaned", f"session not cleaned: {post_status}")

        # 6. Fail closed if post-restart inspection still reports dirty
        rt.clean_inspection_on_restart = False
        s2 = ctrl.frida_session_start(opt_in=True, port=28123)
        require(s2["ok"] is True, f"second session start failed: {s2}")
        dirty_clean = ctrl.frida_session_cleanup_and_restart()
        require(dirty_clean["ok"] is False and dirty_clean["errorCode"] == "post_restart_inspection_dirty", f"dirty post-restart not rejected: {dirty_clean}")

        # 7. reconcile_inspection_host fails closed while guest is dirty, succeeds once guest is clean
        gen_script.write_text("console.log('stale');\n", encoding="utf-8")
        rt.daemon.inspection["inspectionClean"] = False
        rec_dirty = ctrl.reconcile_inspection_host(verify_guest_clean=True)
        require(rec_dirty["ok"] is False and rec_dirty["errorCode"] == "inspection_guest_not_clean", f"reconcile cleared dirty guest ledger: {rec_dirty}")
        require(gen_script.exists(), "stale file must not be cleared when guest check fails")

        rt.daemon.inspection = {
            "ok": True,
            "schema": INSPECTION_STATUS_SCHEMA,
            "inspectionClean": True,
            "processesActive": False,
            "artifactsPresent": False,
            "caOverlayPresent": False,
            "restartRequired": False,
        }
        rt.adb_calls.clear()
        rec_clean = ctrl.reconcile_inspection_host(verify_guest_clean=True)
        require(
            rec_clean["ok"] is True
            and rec_clean["skipped"] is False
            and rec_clean["removedForwardPort"] == 28123
            and rec_clean["hostGeneratedRemoved"] == 1
            and rec_clean["fridaStateCleared"] is True
            and not gen_script.exists(),
            f"reconcile_inspection_host failed: {rec_clean}",
        )
        require(["forward", "--remove", "tcp:28123"] in rt.adb_calls, "stale Frida forward not removed")

        # Subsequent call is fast no-op
        rt.adb_calls.clear()
        rt.daemon.calls.clear()
        rec_noop = ctrl.reconcile_inspection_host()
        require(
            rec_noop["ok"] is True
            and rec_noop["skipped"] is True
            and len(rt.adb_calls) == 0
            and len(rt.daemon.calls) == 0,
            f"second reconcile_inspection_host not no-op: {rec_noop}",
        )


def main() -> int:
    tests = (
        ("static_compat_and_privacy", test_static_compat_and_privacy),
        ("real_runtime_manager_adapter_contract", test_real_runtime_manager_adapter_contract),
        ("app_lifecycle_info_and_permissions", test_app_lifecycle_info_and_permissions),
        ("logcat_bounded_ring", test_logcat_bounded_ring),
        ("ports_forward_reverse_reconcile_and_jdwp", test_ports_forward_reverse_reconcile_and_jdwp),
        ("host_only_capture_and_network_shaping_and_macos_capabilities", test_host_only_capture_and_network_shaping_and_macos_capabilities),
        ("reversible_system_ca_and_private_key_rejection", test_reversible_system_ca_and_private_key_rejection),
        ("stealth_frida_guaranteed_cleanup_restart_and_reconcile_host", test_stealth_frida_guaranteed_cleanup_restart_and_reconcile_host),
    )
    passed: list[str] = []
    for name, fn in tests:
        fn()
        passed.append(name)
    print(json.dumps({"ok": True, "passed": passed, "count": len(passed)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
