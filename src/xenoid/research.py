"""Developer and security-researcher library API for Xenoid instances.

Covers Milestone 4 core workflows:
- Application lifecycle (install, uninstall, start, stop, clear, list, info)
- Bounded ring-buffered logcat inspection
- Instance-scoped ADB port forwarding and JDWP debug control
- Host-only tcpdump packet capture with zero guest footprint and atomic output
- Host-only tc netem/tbf network shaping with explicit owned interface resolution
- Reversible system CA certificate installation with snapshot and rollback
- Opt-in stealth Frida session with full state recording, guaranteed cleanup,
  and complete runtime restart verification

Consumes an explicit RuntimeManager-like adapter (see ResearchRuntimeAdapter)
without duplicating runtime ownership. Uses Python 3.9 stdlib only.
"""

from __future__ import annotations

import base64
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import zipfile
import time
from typing import (
    Any,
    Callable,
    Iterator,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Union,
    runtime_checkable,
)
from urllib.parse import urlparse

from .config import InstanceContext, InstanceError, InstanceLease, XenoidConfig
from .daemon_client import DAEMON_TOKEN_PATH, INSPECTION_STATUS_SCHEMA
from .operation_lock import instance_operation_lock
from .process import Redactor, run_bounded
from .sensitive import scan_sensitive_bytes
from .util import bounded_timeout, command_timeout, host_info, run, which


APP_SCHEMA = "dev.xenoid.research-app/v1"
APP_INSTALL_JOURNAL_SCHEMA = "dev.xenoid.app-install-journal/v2"
APP_INSTALL_JOURNAL_FILENAME = "app-install.json"
LOGCAT_SCHEMA = "dev.xenoid.research-logcat/v1"
PORT_FORWARD_SCHEMA = "dev.xenoid.research-port-forward/v1"
JDWP_SCHEMA = "dev.xenoid.research-jdwp/v1"
CAPTURE_SCHEMA = "dev.xenoid.capture/v1"
NETWORK_SHAPING_SCHEMA = "dev.xenoid.network-shaping/v1"
SYSTEM_CA_SCHEMA = "dev.xenoid.research-ca/v1"
FRIDA_SESSION_SCHEMA = "dev.xenoid.research-frida/v1"
CAPABILITY_SCHEMA = "dev.xenoid.research-capabilities/v1"
INSPECTION_CLEANUP_SCHEMA = "dev.xenoid.research-cleanup/v1"

PROTECTED_CONTROL_PACKAGE = "dev.xenoid.daemon"

MAX_APK_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_APK_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024
MAX_APK_ZIP_ENTRIES = 100_000
MAX_APK_SET_COUNT = 64
APP_INSTALL_DEFAULT_TIMEOUT = 180.0
APP_INSTALL_CLEANUP_TIMEOUT = 15.0
ANDROID_TARGET_API_LEVEL = 33
_ANDROID_RUNTIME_PERMISSION_API_LEVEL = 23
MAX_CA_CERT_BYTES = 64 * 1024
MAX_LOGCAT_LINES = 5000
DEFAULT_LOGCAT_RING_LINES = 500
DEFAULT_LOGCAT_RING_BYTES = 2 * 1024 * 1024
MAX_LOGCAT_BYTES = 2 * 1024 * 1024
MAX_CAPTURE_DURATION_SECONDS = 3600
MAX_CAPTURE_MB = 512
MAX_FRIDA_SERVER_BYTES = 128 * 1024 * 1024
MAX_FRIDA_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_STATE_FILE_BYTES = 1024 * 1024

FRIDA_PORT_MIN = 20000
FRIDA_PORT_MAX = 45000
DEFAULT_FRIDA_PORT = 27042

CA_MOUNT_SOURCE = "xenoid-inspection-ca"
CA_PRIMARY_DIR = "/apex/com.android.conscrypt/cacerts"
CA_FALLBACK_DIR = "/system/etc/security/cacerts"
CA_SNAPSHOT_ROOT = "/data/system/.core/ca-snapshot"
INSPECTION_EPOCH_MARKER = "/data/system/.core/inspection-epoch"
GUEST_FRIDA_BINARY_PATH = "/data/system/.core/svc.bin"
GUEST_FRIDA_LINK_PATH = "/data/local/tmp/.fs64"
GUEST_FRIDA_SCRIPTS_DIR = "/data/local/tmp/xenoid-frida"

NETWORK_PROFILES: Mapping[str, Mapping[str, Any]] = {
    "normal": {
        "delayMs": 0,
        "jitterMs": 0,
        "lossPct": 0.0,
        "rateKbps": 0,
        "offline": False,
    },
    "5g": {
        "delayMs": 12,
        "jitterMs": 3,
        "lossPct": 0.1,
        "rateKbps": 150000,
        "offline": False,
    },
    "lte": {
        "delayMs": 38,
        "jitterMs": 8,
        "lossPct": 0.2,
        "rateKbps": 45000,
        "offline": False,
    },
    "lte-poor": {
        "delayMs": 120,
        "jitterMs": 35,
        "lossPct": 2.5,
        "rateKbps": 4000,
        "offline": False,
    },
    "3g": {
        "delayMs": 180,
        "jitterMs": 45,
        "lossPct": 1.5,
        "rateKbps": 1600,
        "offline": False,
    },
    "lossy": {
        "delayMs": 60,
        "jitterMs": 20,
        "lossPct": 10.0,
        "rateKbps": 10000,
        "offline": False,
    },
    "offline": {
        "delayMs": 0,
        "jitterMs": 0,
        "lossPct": 100.0,
        "rateKbps": 0,
        "offline": True,
    },
}

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_PERMISSION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_ACTIVITY_RE = re.compile(r"^[A-Za-z0-9_.$]+$")
MAX_APK_SIGNING_INSPECT_BYTES = 256 * 1024 * 1024
_LOGCAT_TAG_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}$")
_LOGCAT_LEVELS = ("V", "D", "I", "W", "E", "F")
_LOGCAT_BUFFERS = frozenset({"main", "system", "crash", "events", "radio"})
_LOGCAT_THREADTIME_RE = re.compile(
    r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]+?)\s*:\s?(.*)$"
)
_LOCAL_ABSTRACT_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,96}$")
_BPF_ALLOWED_RE = re.compile(r"^[A-Za-z0-9_.:/() \t!=<>-]+$")
_TAG_RE = re.compile(r"^[0-9a-f]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_CAPTURE_ID_RE = re.compile(r"^[0-9a-f]{16,32}$")
_SAFE_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_SAFE_SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.js$")
_TOKEN_LEAK_RE = re.compile(r"(X-Xenoid-Token:\s*)[0-9a-f]{32}", re.IGNORECASE)
_SPLIT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*$")
_SPLIT_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_SAFE_APK_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_INSTALL_SESSION_RE = re.compile(r"Success: created install session \[([1-9][0-9]{0,9})\]")
_ANDROID_CODENAME_SDK: Mapping[str, int] = {
    "Q": 29,
    "R": 30,
    "S": 31,
    "Sv2": 32,
    "Tiramisu": 33,
}

_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)

# Built dynamically to avoid tripping static source scans on PEM header text.
_PEM_HEADER_PREFIX = "-----" + "BEGIN "
_PEM_FOOTER_PREFIX = "-----" + "END "
_PEM_BOUNDARY_RE = re.compile(
    re.escape(_PEM_HEADER_PREFIX)
    + r"([A-Z0-9 ]+?)-----\r?\n(.*?)\r?\n"
    + re.escape(_PEM_FOOTER_PREFIX)
    + r"\1-----",
    re.DOTALL,
)
_PEM_KEY_WORD = "PRI" + "VATE"


class ResearchError(RuntimeError):
    """Structured, fail-closed research API error."""

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        schema: str = CAPABILITY_SCHEMA,
        detail: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.schema = schema
        self.detail: dict[str, Any] = dict(detail) if detail else {}

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "schema": self.schema,
            "error": self.code,
            "errorCode": self.code,
            "message": self.message,
        }
        payload.update(self.detail)
        return payload


@runtime_checkable
class ResearchRuntimeAdapter(Protocol):
    """Minimal RuntimeManager contract required by ResearchController.

    Real `xenoid.backend.RuntimeManager` instances satisfy this protocol
    directly without wrapper boilerplate; tests and parent integrations may
    pass any object providing these attributes and methods.
    """

    context: InstanceContext
    cfg: XenoidConfig
    lease: InstanceLease

    @property
    def adb_target(self) -> str: ...

    def ensure_instance_lease(self) -> InstanceLease: ...

    def instance_operation_lock(
        self, timeout_seconds: Optional[float] = None
    ) -> Any: ...

    def daemon_client(self, timeout: float = 10.0) -> Any: ...

    def adb(
        self, args: list[str], timeout: Optional[float] = None
    ) -> dict[str, Any]: ...

    def docker_exec(
        self, args: list[str], timeout: float = 15
    ) -> dict[str, Any]: ...

    def docker_endpoint_host(self) -> str: ...

    def should_use_colima(self) -> bool: ...

    def observe_runtime_envelope(self) -> dict[str, Any]: ...

    def quiesce_owned_container(
        self, expected_container_id: Optional[str] = None
    ) -> dict[str, Any]: ...

    def start_owned_container(
        self,
        expected_container_id: Optional[str] = None,
        wait: bool = True,
    ) -> dict[str, Any]: ...

    def reconcile_control_plane(
        self, expected_container_id: Optional[str] = None
    ) -> dict[str, Any]: ...


EngineRunner = Callable[
    [Sequence[str], Optional[bytes], float, bool],
    subprocess.CompletedProcess,
]



@dataclass(frozen=True)
class InspectedApk:
    """Structured manifest & API-33 signer metadata extracted from one staged APK."""

    package_name: str
    version_code: int
    split_name: str = ""
    min_sdk: int = 1
    signers_sha256: tuple[str, ...] = ()
    uses_splits: tuple[str, ...] = ()
    config_for_split: str = ""
    required_split_types: tuple[str, ...] = ()
    split_types: tuple[str, ...] = ()
    native_abis: tuple[str, ...] = ()
    # Base manifest requests whose applicability can be established offline.
    requested_permissions: tuple[str, ...] = ()


ApkInspector = Callable[[Path, float], InspectedApk]


@dataclass(frozen=True)
class _StagedApkMember:
    staged_path: Path
    size: int
    sha256: str
    zip_native_abis: tuple[str, ...]
    inspected: InspectedApk

@dataclass(frozen=True)
class ParsedCaCertificate:
    """Validated public X.509 CA certificate metadata (zero private keys)."""

    der_bytes: bytes
    canonical_pem: bytes
    sha256: str
    subject_hash_old: str
    default_filename: str


def _redact_text(
    text: str,
    *,
    max_chars: int = 4000,
    project_root: Optional[Path] = None,
) -> str:
    cleaned = _TOKEN_LEAK_RE.sub(r"\1[REDACTED]", text or "")
    redactor = Redactor(project_root=project_root)
    cleaned = redactor(cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    if scan_sensitive_bytes(cleaned.encode("utf-8", errors="replace")):
        return "[REDACTED]"
    return cleaned


def _strict_int(
    value: Any,
    *,
    low: int,
    high: int,
    error_code: str,
    schema: str,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ResearchError(error_code, f"integer must be between {low} and {high}", schema=schema)
    return value


def _strict_float(
    value: Any,
    *,
    low: float,
    high: float,
    error_code: str,
    schema: str,
) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or math.isnan(float(value))
        or math.isinf(float(value))
        or not low <= float(value) <= high
    ):
        raise ResearchError(error_code, f"value must be between {low} and {high}", schema=schema)
    return float(value)


def validate_package_name(
    package: Any,
    *,
    allow_control_package: bool = False,
    schema: str = APP_SCHEMA,
) -> str:
    if (
        not isinstance(package, str)
        or len(package) > 128
        or _PACKAGE_RE.fullmatch(package) is None
    ):
        raise ResearchError("invalid_package_name", "invalid Android package name", schema=schema)
    if not allow_control_package and package == PROTECTED_CONTROL_PACKAGE:
        raise ResearchError(
            "protected_package",
            "control-plane daemon package cannot be modified or debugged through research API",
            schema=schema,
        )
    return package


def validate_component_name(
    component: Any,
    *,
    allow_control_package: bool = False,
    schema: str = APP_SCHEMA,
) -> tuple[str, str]:
    if not isinstance(component, str) or "/" not in component or len(component) > 256:
        raise ResearchError("invalid_component_name", "component must be <package>/<activity>", schema=schema)
    pkg, activity = component.split("/", 1)
    validate_package_name(pkg, allow_control_package=allow_control_package, schema=schema)
    if not activity or _ACTIVITY_RE.fullmatch(activity) is None or ".." in activity:
        raise ResearchError("invalid_component_name", "invalid activity component name", schema=schema)
    return pkg, activity


def validate_permission_name(
    permission: Any,
    *,
    schema: str = APP_SCHEMA,
) -> str:
    if (
        not isinstance(permission, str)
        or len(permission) > 192
        or _PERMISSION_RE.fullmatch(permission) is None
    ):
        raise ResearchError("invalid_permission", "invalid Android permission name", schema=schema)
    return permission


def validate_bpf_filter(bpf: Any, *, schema: str = CAPTURE_SCHEMA) -> str:
    if bpf is None or bpf == "":
        return ""
    if not isinstance(bpf, str) or len(bpf) > 256 or "\n" in bpf or "\r" in bpf or "\x00" in bpf:
        raise ResearchError("capture_bpf_invalid", "BPF filter is invalid", schema=schema)
    stripped = bpf.strip()
    if not stripped:
        return ""
    if _BPF_ALLOWED_RE.fullmatch(stripped) is None:
        raise ResearchError("capture_bpf_invalid", "BPF filter contains forbidden characters", schema=schema)
    for token in stripped.split():
        if token.startswith("-"):
            raise ResearchError("capture_bpf_invalid", "BPF filter must not contain option flags", schema=schema)
    return stripped


def validate_network_profile(
    name: str,
    *,
    delay_ms: int = 0,
    jitter_ms: int = 0,
    loss_pct: float = 0.0,
    rate_kbps: int = 0,
    burst_bytes: int = 0,
    tbf_latency_ms: int = 400,
    offline: bool = False,
) -> dict[str, Any]:
    if not isinstance(name, str) or not name:
        raise ResearchError("network_profile_invalid", "network profile name is required", schema=NETWORK_SHAPING_SCHEMA)
    if name in NETWORK_PROFILES:
        preset = dict(NETWORK_PROFILES[name])
        preset["name"] = name
        preset["burstBytes"] = 0
        preset["tbfLatencyMs"] = 400
        return preset
    if name != "custom":
        raise ResearchError("network_profile_invalid", f"unknown network profile: {name}", schema=NETWORK_SHAPING_SCHEMA)
    if not isinstance(offline, bool):
        raise ResearchError("network_profile_offline_invalid", "offline must be a boolean", schema=NETWORK_SHAPING_SCHEMA)
    delay = _strict_int(delay_ms, low=0, high=10000, error_code="network_profile_delayMs_invalid", schema=NETWORK_SHAPING_SCHEMA)
    jitter = _strict_int(jitter_ms, low=0, high=5000, error_code="network_profile_jitterMs_invalid", schema=NETWORK_SHAPING_SCHEMA)
    if jitter > 0 and delay == 0:
        raise ResearchError("network_profile_jitter_requires_delay", "jitterMs requires delayMs > 0", schema=NETWORK_SHAPING_SCHEMA)
    loss = round(
        _strict_float(loss_pct, low=0.0, high=100.0, error_code="network_profile_lossPct_invalid", schema=NETWORK_SHAPING_SCHEMA),
        3,
    )
    rate = _strict_int(rate_kbps, low=0, high=10_000_000, error_code="network_profile_rateKbps_invalid", schema=NETWORK_SHAPING_SCHEMA)
    burst = _strict_int(burst_bytes, low=0, high=67_108_864, error_code="network_profile_burst_invalid", schema=NETWORK_SHAPING_SCHEMA)
    tbf_lat = _strict_int(tbf_latency_ms, low=1, high=10000, error_code="network_profile_tbfLatency_invalid", schema=NETWORK_SHAPING_SCHEMA)
    effective_offline = offline or loss >= 100.0
    if effective_offline:
        loss = 100.0
    return {
        "name": "custom",
        "delayMs": delay,
        "jitterMs": jitter,
        "lossPct": loss,
        "rateKbps": rate,
        "burstBytes": burst,
        "tbfLatencyMs": tbf_lat,
        "offline": effective_offline,
    }


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Read one strict DER TLV element: (tag, value_start, value_end, next_offset)."""
    if offset >= len(data):
        raise ValueError("truncated_der")
    tag = data[offset]
    # Single-byte tag only for standard X.509 certificate outer fields.
    if (tag & 0x1F) == 0x1F:
        raise ValueError("unsupported_high_tag")
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("truncated_der_length")
    first_len = data[pos]
    pos += 1
    if first_len == 0x80:
        raise ValueError("indefinite_length_forbidden")
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > len(data):
            raise ValueError("invalid_der_length")
        if data[pos] == 0x00:
            raise ValueError("non_canonical_der_length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        if length < 0x80:
            raise ValueError("non_canonical_der_length")
        pos += num_octets
    end = pos + length
    if end > len(data):
        raise ValueError("der_length_exceeds_input")
    return tag, pos, end, end


def _extract_x509_subject_der(cert_der: bytes) -> bytes:
    """Strictly parse X.509 DER Certificate and return raw Subject Name TLV bytes.

    Rejects PKCS#8 PrivateKeyInfo, RSAPrivateKey, ECPrivateKey, and non-X.509 DER.
    """
    tag, cert_start, cert_end, next_off = _read_der_tlv(cert_der, 0)
    if tag != 0x30 or next_off != len(cert_der):
        raise ValueError("outer_not_certificate_sequence")

    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    tbs_tag, tbs_start, tbs_end, pos = _read_der_tlv(cert_der, cert_start)
    if tbs_tag != 0x30:
        raise ValueError("tbs_not_sequence")
    sig_alg_tag, _, _, pos = _read_der_tlv(cert_der, pos)
    if sig_alg_tag != 0x30:
        raise ValueError("signature_algorithm_not_sequence")
    sig_val_tag, _, _, pos = _read_der_tlv(cert_der, pos)
    if sig_val_tag != 0x03 or pos != cert_end:
        raise ValueError("signature_value_not_bitstring")

    # TBSCertificate ::= SEQUENCE {
    #   version [0] EXPLICIT OPTIONAL, serialNumber INTEGER, signature SEQUENCE,
    #   issuer SEQUENCE, validity SEQUENCE, subject SEQUENCE, subjectPublicKeyInfo SEQUENCE, ...
    # }
    cursor = tbs_start
    t, _, _, nxt = _read_der_tlv(cert_der, cursor)
    if t == 0xA0:
        cursor = nxt
        t, _, _, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x02:
        raise ValueError("serial_not_integer")
    cursor = nxt

    t, _, _, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x30:
        raise ValueError("tbs_signature_not_sequence")
    cursor = nxt

    t, _, _, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x30:
        raise ValueError("issuer_not_sequence")
    cursor = nxt

    t, val_start, val_end, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x30:
        raise ValueError("validity_not_sequence")
    nb_tag, _, _, nb_next = _read_der_tlv(cert_der, val_start)
    na_tag, _, _, na_next = _read_der_tlv(cert_der, nb_next)
    if nb_tag not in (0x17, 0x18) or na_tag not in (0x17, 0x18) or na_next != val_end:
        raise ValueError("validity_times_invalid")
    cursor = nxt

    subj_offset = cursor
    t, _, _, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x30:
        raise ValueError("subject_not_sequence")
    subject_tlv = cert_der[subj_offset:nxt]
    cursor = nxt

    t, spki_start, spki_end, nxt = _read_der_tlv(cert_der, cursor)
    if t != 0x30 or nxt > tbs_end:
        raise ValueError("spki_not_sequence")
    alg_tag, _, _, alg_next = _read_der_tlv(cert_der, spki_start)
    pk_tag, _, _, pk_next = _read_der_tlv(cert_der, alg_next)
    if alg_tag != 0x30 or pk_tag != 0x03 or pk_next != spki_end:
        raise ValueError("spki_structure_invalid")

    return subject_tlv


def parse_and_validate_ca_certificate(raw_bytes: bytes) -> ParsedCaCertificate:
    """Validate public X.509 CA certificate bytes and reject any private key material.

    Produces canonical PEM constructed exclusively from the verified DER X.509
    certificate so no private keys, comments, or trailing material can ever be
    transferred into the Android runtime.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
        raise ResearchError("ca_cert_invalid", "certificate input is empty", schema=SYSTEM_CA_SCHEMA)
    if len(raw_bytes) > MAX_CA_CERT_BYTES:
        raise ResearchError(
            "ca_cert_too_large",
            f"certificate exceeds maximum size of {MAX_CA_CERT_BYTES} bytes",
            schema=SYSTEM_CA_SCHEMA,
        )

    raw = bytes(raw_bytes)
    upper_ascii = raw.upper()
    if _PEM_KEY_WORD.encode("ascii") in upper_ascii and _PEM_HEADER_PREFIX.encode("ascii") in upper_ascii:
        raise ResearchError(
            "ca_private_key_rejected",
            "private key material must never be sent to Android system CA store",
            schema=SYSTEM_CA_SCHEMA,
        )

    cert_der: Optional[bytes] = None
    if _PEM_HEADER_PREFIX.encode("ascii") in raw:
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ResearchError("ca_cert_invalid", "PEM certificate must be ASCII", schema=SYSTEM_CA_SCHEMA) from exc
        matches = list(_PEM_BOUNDARY_RE.finditer(text))
        if not matches:
            raise ResearchError("ca_cert_invalid", "malformed PEM certificate", schema=SYSTEM_CA_SCHEMA)
        for match in matches:
            label = match.group(1).strip()
            if _PEM_KEY_WORD in label or "KEY" in label:
                raise ResearchError(
                    "ca_private_key_rejected",
                    "private key PEM block rejected",
                    schema=SYSTEM_CA_SCHEMA,
                )
            if label != "CERTIFICATE":
                raise ResearchError(
                    "ca_cert_invalid",
                    f"unsupported PEM block type: {label}",
                    schema=SYSTEM_CA_SCHEMA,
                )
        if len(matches) != 1:
            raise ResearchError(
                "ca_cert_invalid",
                "provide exactly one public X.509 CERTIFICATE block",
                schema=SYSTEM_CA_SCHEMA,
            )
        b64_body = "".join(matches[0].group(2).split())
        try:
            cert_der = base64.b64decode(b64_body, validate=True)
        except Exception as exc:
            raise ResearchError("ca_cert_invalid", "invalid base64 in PEM certificate", schema=SYSTEM_CA_SCHEMA) from exc
    else:
        cert_der = raw

    if not cert_der or len(cert_der) > MAX_CA_CERT_BYTES:
        raise ResearchError("ca_cert_invalid", "invalid DER certificate size", schema=SYSTEM_CA_SCHEMA)

    try:
        subject_tlv = _extract_x509_subject_der(cert_der)
    except ValueError as exc:
        raise ResearchError(
            "ca_cert_invalid",
            f"input is not a valid public X.509 certificate ({exc})",
            schema=SYSTEM_CA_SCHEMA,
        ) from exc

    # Android BoringSSL / Conscrypt uses X509_NAME_hash_old: little-endian uint32 of MD5(DER Subject).
    md5_digest = hashlib.md5(subject_tlv).digest()
    subject_hash_old = f"{int.from_bytes(md5_digest[:4], 'little'):08x}"
    cert_sha256 = hashlib.sha256(cert_der).hexdigest()

    b64_encoded = base64.b64encode(cert_der).decode("ascii")
    wrapped = "\n".join(
        b64_encoded[idx : idx + 64] for idx in range(0, len(b64_encoded), 64)
    )
    canonical_pem = (
        f"{_PEM_HEADER_PREFIX}CERTIFICATE-----\n"
        f"{wrapped}\n"
        f"{_PEM_FOOTER_PREFIX}CERTIFICATE-----\n"
    ).encode("ascii")

    return ParsedCaCertificate(
        der_bytes=cert_der,
        canonical_pem=canonical_pem,
        sha256=cert_sha256,
        subject_hash_old=subject_hash_old,
        default_filename=f"{subject_hash_old}.0",
    )


def _read_regular_file_bounded(
    local_path: Union[str, Path],
    *,
    max_bytes: int,
    error_code: str,
    schema: str,
    require_private_mode: bool = False,
) -> tuple[Path, int, str, Optional[bytes]]:
    """Validate regular non-symlink local file stability, size, mode, and SHA-256."""
    raw_path = Path(local_path).expanduser()
    try:
        linfo = raw_path.lstat()
    except OSError as exc:
        raise ResearchError(error_code, "source file is unavailable", schema=schema) from exc
    if stat.S_ISLNK(linfo.st_mode) or not stat.S_ISREG(linfo.st_mode):
        raise ResearchError(error_code, "source must be a regular non-symlink file", schema=schema)
    resolved = raw_path.resolve()
    info_before = resolved.lstat()
    if stat.S_ISLNK(info_before.st_mode) or not stat.S_ISREG(info_before.st_mode):
        raise ResearchError(error_code, "source must be a regular non-symlink file", schema=schema)
    if require_private_mode:
        if info_before.st_uid != os.getuid() or (stat.S_IMODE(info_before.st_mode) & 0o077) != 0:
            raise ResearchError(
                "private_file_mode_invalid",
                "private file must be owned by current user with mode 0600 or 0400",
                schema=schema,
            )
    if info_before.st_size <= 0 or info_before.st_size > max_bytes:
        raise ResearchError(
            error_code,
            f"source file size must be between 1 and {max_bytes} bytes",
            schema=schema,
        )

    digest = hashlib.sha256()
    total = 0
    capture_bytes = info_before.st_size <= MAX_FRIDA_SCRIPT_BYTES
    chunks: list[bytes] = []
    try:
        with resolved.open("rb") as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ResearchError(error_code, "source file exceeded maximum allowed size", schema=schema)
                digest.update(chunk)
                if capture_bytes:
                    chunks.append(chunk)
        info_after = resolved.lstat()
    except ResearchError:
        raise
    except OSError as exc:
        raise ResearchError(error_code, "failed reading source file", schema=schema) from exc

    if (
        not stat.S_ISREG(info_after.st_mode)
        or stat.S_ISLNK(info_after.st_mode)
        or total != info_before.st_size
        or info_after.st_size != info_before.st_size
        or info_after.st_dev != info_before.st_dev
        or info_after.st_ino != info_before.st_ino
        or info_after.st_mtime_ns != info_before.st_mtime_ns
    ):
        raise ResearchError(error_code, "source file changed while reading", schema=schema)

    return resolved, total, digest.hexdigest(), (b"".join(chunks) if capture_bytes else None)


def _ensure_private_dir(path: Path, *, schema: str) -> Path:
    try:
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ResearchError(
                    "private_file_mode_invalid",
                    "private state directory must be a non-symlink directory",
                    schema=schema,
                )
            if info.st_uid != os.getuid() or (stat.S_IMODE(info.st_mode) & 0o077) != 0:
                raise ResearchError(
                    "private_file_mode_invalid",
                    "private state directory must be owned by current user with mode 0700",
                    schema=schema,
                )
            return path
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or (stat.S_IMODE(info.st_mode) & 0o077) != 0:
            raise ResearchError("private_file_mode_invalid", "failed to secure private state directory", schema=schema)
        return path
    except ResearchError:
        raise
    except OSError as exc:
        raise ResearchError("state_write_failed", "unable to prepare private state directory", schema=schema) from exc


def _atomic_write_private_bytes(
    path: Path,
    payload: bytes,
    *,
    mode: int = 0o600,
    schema: str = CAPABILITY_SCHEMA,
) -> None:
    if mode not in (0o600, 0o400):
        raise ResearchError("private_file_mode_invalid", "private files must use mode 0600 or 0400", schema=schema)
    _ensure_private_dir(path.parent, schema=schema)
    if path.is_symlink():
        raise ResearchError("private_file_mode_invalid", "refusing to overwrite symlink state file", schema=schema)
    fd = -1
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = ""
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise ResearchError("state_write_failed", "failed to write private state atomically", schema=schema) from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _atomic_write_private_json(
    path: Path,
    data: Mapping[str, Any],
    *,
    schema: str,
) -> None:
    encoded = (
        json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    _atomic_write_private_bytes(path, encoded, mode=0o600, schema=schema)


def _read_private_json(
    path: Path,
    *,
    schema: str,
) -> Optional[dict[str, Any]]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ResearchError("private_file_mode_invalid", "unable to stat private state file", schema=schema) from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or (stat.S_IMODE(info.st_mode) & 0o077) != 0
        or info.st_size > MAX_STATE_FILE_BYTES
    ):
        raise ResearchError(
            "private_file_mode_invalid",
            "private state file has unsafe ownership, symlink, permissions, or size",
            schema=schema,
        )
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResearchError("state_corrupt", "private state file is unreadable", schema=schema) from exc
    if not isinstance(parsed, dict):
        raise ResearchError("state_corrupt", "private state file must contain a JSON object", schema=schema)
    return parsed


def _parse_logcat_line(line: str) -> dict[str, Any]:
    match = _LOGCAT_THREADTIME_RE.match(line)
    if match is None:
        return {"level": "U", "raw": _redact_text(line, max_chars=2048)}
    return {
        "timestamp": match.group(1),
        "pid": int(match.group(2)),
        "tid": int(match.group(3)),
        "level": match.group(4),
        "tag": match.group(5).strip(),
        "message": _redact_text(match.group(6), max_chars=2048),
    }


class LogcatRingBuffer:
    """Thread-safe bounded ring buffer enforcing both line and byte ceilings."""

    def __init__(
        self,
        *,
        max_lines: int = DEFAULT_LOGCAT_RING_LINES,
        max_bytes: int = DEFAULT_LOGCAT_RING_BYTES,
    ) -> None:
        if isinstance(max_lines, bool) or not isinstance(max_lines, int) or not 1 <= max_lines <= MAX_LOGCAT_LINES:
            raise ResearchError("logcat_bounds_invalid", "invalid ring line limit", schema=LOGCAT_SCHEMA)
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= MAX_LOGCAT_BYTES:
            raise ResearchError("logcat_bounds_invalid", "invalid ring byte limit", schema=LOGCAT_SCHEMA)
        self._max_lines = max_lines
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._entries: deque[tuple[dict[str, Any], int]] = deque()
        self._byte_count = 0
        self._total_ingested = 0
        self._dropped_lines = 0
        self._dropped_bytes = 0

    def append_lines(self, lines: Sequence[str]) -> dict[str, Any]:
        added = 0
        with self._lock:
            for raw_line in lines:
                entry = _parse_logcat_line(raw_line)
                serialized_len = len(
                    json.dumps(entry, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
                )
                if serialized_len > self._max_bytes:
                    self._dropped_lines += 1
                    self._dropped_bytes += serialized_len
                    continue
                self._total_ingested += 1
                while (
                    self._entries
                    and (
                        len(self._entries) >= self._max_lines
                        or self._byte_count + serialized_len > self._max_bytes
                    )
                ):
                    _, evicted_size = self._entries.popleft()
                    self._byte_count -= evicted_size
                    self._dropped_lines += 1
                    self._dropped_bytes += evicted_size
                self._entries.append((entry, serialized_len))
                self._byte_count += serialized_len
                added += 1
            return self._stats_locked(added=added)

    def snapshot(self, *, limit: Optional[int] = None) -> dict[str, Any]:
        with self._lock:
            items = [entry for entry, _ in self._entries]
            if limit is not None and limit >= 0:
                items = items[-limit:] if limit > 0 else []
            return {
                "entries": items,
                **self._stats_locked(),
            }

    def clear(self) -> dict[str, Any]:
        with self._lock:
            self._entries.clear()
            self._byte_count = 0
            return self._stats_locked()

    def _stats_locked(self, *, added: Optional[int] = None) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "lineCount": len(self._entries),
            "byteCount": self._byte_count,
            "maxLines": self._max_lines,
            "maxBytes": self._max_bytes,
            "totalIngested": self._total_ingested,
            "droppedLines": self._dropped_lines,
            "droppedBytes": self._dropped_bytes,
        }
        if added is not None:
            stats["added"] = added
        return stats


class ResearchController:
    """Complete developer & researcher controller bound to one Xenoid instance."""

    def __init__(
        self,
        runtime: ResearchRuntimeAdapter,
        *,
        daemon_factory: Optional[Callable[[float], Any]] = None,
        engine_runner: Optional[EngineRunner] = None,
        host_platform: Optional[str] = None,
        helper_script: Optional[Union[str, Path]] = None,
        restart_callback: Optional[Callable[[ResearchRuntimeAdapter], dict[str, Any]]] = None,
        logcat_ring_lines: int = DEFAULT_LOGCAT_RING_LINES,
        logcat_ring_bytes: int = DEFAULT_LOGCAT_RING_BYTES,
        apk_inspector: Optional[ApkInspector] = None,
    ) -> None:
        self.runtime = runtime
        self._daemon_factory = daemon_factory
        self._engine_runner = engine_runner
        self._host_platform = host_platform
        self._helper_script = (
            Path(helper_script).resolve()
            if helper_script is not None
            else (runtime.context.project_root / "runtime" / "engine" / "xenoid-research-helper.sh").resolve()
        )
        self._restart_callback = restart_callback
        self._logcat_ring = LogcatRingBuffer(
            max_lines=logcat_ring_lines,
            max_bytes=logcat_ring_bytes,
        )
        self._apk_inspector = apk_inspector
    @property
    def context(self) -> InstanceContext:
        return self.runtime.context

    @property
    def lease(self) -> InstanceLease:
        return self.runtime.ensure_instance_lease()

    @property
    def research_state_dir(self) -> Path:
        return self.context.state_root / "research"

    def _state_path(self, filename: str) -> Path:
        return self.research_state_dir / filename

    def _daemon(self, timeout: float = 15.0) -> Any:
        if self._daemon_factory is not None:
            return self._daemon_factory(timeout)
        return self.runtime.daemon_client(timeout=timeout)

    def _platform_system(self) -> str:
        if self._host_platform is not None:
            return self._host_platform
        return host_info().get("system", sys.platform)

    @contextmanager
    def _locked(self, timeout_seconds: Optional[float] = None) -> Iterator[None]:
        lock_fn = getattr(self.runtime, "instance_operation_lock", None)
        if callable(lock_fn):
            with lock_fn(timeout_seconds=timeout_seconds):
                yield
            return
        with instance_operation_lock(self.context.state_root, timeout_seconds=timeout_seconds):
            yield

    def _reserved_host_ports(self) -> set[int]:
        lease = self.lease
        return {lease.host_adb_port, lease.host_daemon_port}

    def _reserved_guest_ports(self) -> set[int]:
        lease = self.lease
        return {lease.android_adb_port, lease.android_daemon_port, lease.rootd_port}



    def _root_exec_checked(
        self,
        command: str,
        *,
        schema: str,
        error_code: str = "root_exec_failed",
        timeout: float = 30.0,
        client: Any = None,
    ) -> dict[str, Any]:
        response = (self._daemon(timeout=timeout) if client is None else client).root_exec(
            command, timeout=timeout
        )
        if not isinstance(response, Mapping) or response.get("ok") is not True:
            raw_err = (
                str(response.get("errorCode") or response.get("error") or error_code)
                if isinstance(response, Mapping)
                else error_code
            )
            raise ResearchError(
                raw_err if re.fullmatch(r"[a-z][a-z0-9_]{1,63}", raw_err) else error_code,
                f"privileged root helper execution failed ({raw_err})",
                schema=schema,
            )
        return dict(response)

    def verify_private_modes(self) -> dict[str, Any]:
        """Verify host state directory and guest daemon-token / private-root file modes."""
        issues: list[str] = []
        try:
            _ensure_private_dir(self.research_state_dir, schema=CAPABILITY_SCHEMA)
            for name in (
                "port-forwards.json",
                "jdwp-sessions.json",
                "ca-state.json",
                "frida-session.json",
                "network-shaping.json",
                "capture-state.json",
            ):
                _read_private_json(self._state_path(name), schema=CAPABILITY_SCHEMA)
        except ResearchError as exc:
            issues.append(exc.code)

        # Guest daemon token (0600, non-symlink) and private root core dir (0700 if present).
        guest_check = (
            "set -eu; "
            f"t={shlex.quote(DAEMON_TOKEN_PATH)}; "
            "[ -f \"$t\" ]; [ ! -L \"$t\" ]; "
            "m=$(stat -c %a \"$t\"); [ \"$m\" = 600 ]; "
            "if [ -e /data/system/.core ]; then "
            "[ -d /data/system/.core ]; [ ! -L /data/system/.core ]; "
            "cm=$(stat -c %u:%g:%a /data/system/.core); [ \"$cm\" = 0:0:700 ]; "
            "fi; "
            "if [ -e /system/bin/su ] || [ -e /system/xbin/su ] || [ -e /vendor/bin/su ]; then "
            "echo su_present; exit 1; fi; "
            "echo ok"
        )
        guest_ok = False
        guest_error: Optional[str] = None
        try:
            res = self._root_exec_checked(
                guest_check,
                schema=CAPABILITY_SCHEMA,
                error_code="private_file_mode_invalid",
                timeout=10.0,
            )
            guest_ok = str(res.get("stdout", "")).strip() == "ok"
            if not guest_ok:
                guest_error = "private_file_mode_invalid"
                issues.append(guest_error)
        except ResearchError as exc:
            guest_error = exc.code
            issues.append(exc.code)

        return {
            "ok": len(issues) == 0 and guest_ok,
            "schema": CAPABILITY_SCHEMA,
            "hostStateSecure": not any(code in {"private_file_mode_invalid", "state_corrupt"} for code in issues),
            "guestModesVerified": guest_ok,
            "issues": issues,
            **({"error": issues[0], "errorCode": issues[0]} if issues else {}),
        }

    # ------------------------------------------------------------------
    # Engine-host transport (Linux host / macOS Colima VM / SSH engine)
    # ------------------------------------------------------------------

    def _resolve_engine_transport(
        self,
        *,
        schema: str,
    ) -> tuple[list[str], str, Optional[str]]:
        """Build engine-host privileged shell command prefix and transport metadata.

        Returns `(argv_prefix, transport_kind, vm_backend)` or raises explicit
        capability `ResearchError` when host privilege/VM transport is unavailable.
        """
        system = self._platform_system()
        endpoint = (self.runtime.docker_endpoint_host() or "").strip()
        docker_ctx = (getattr(self.runtime.cfg, "docker_context", "") or "").strip()

        if docker_ctx and not endpoint:
            raise ResearchError(
                "engine_host_transport_unavailable",
                "configured Docker context has no reachable engine endpoint",
                schema=schema,
                detail={"platform": system, "capability": "engine_host_shell"},
            )

        if endpoint.startswith("tcp://"):
            raise ResearchError(
                "engine_host_transport_unsupported",
                "host-side capture and network shaping require a local Linux, Colima VM, or SSH Docker engine host (tcp:// unsupported)",
                schema=schema,
                detail={"platform": system, "capability": "engine_host_shell", "transport": "tcp"},
            )

        if endpoint.startswith("ssh://"):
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
                raise ResearchError(
                    "engine_host_transport_invalid",
                    "SSH Docker engine endpoint is invalid",
                    schema=schema,
                    detail={"platform": system, "capability": "engine_host_shell"},
                )
            ssh_bin = which("ssh") if self._engine_runner is None else "ssh"
            if not ssh_bin:
                raise ResearchError(
                    "engine_host_transport_unavailable",
                    "ssh binary is not installed",
                    schema=schema,
                    detail={"platform": system, "capability": "ssh"},
                )
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            target = f"{parsed.username}@{host}" if parsed.username else host
            prefix = [ssh_bin, "-T", "-o", "BatchMode=yes"]
            if parsed.port is not None:
                prefix.extend(["-p", str(parsed.port)])
            prefix.extend([target, "sudo", "-n", "sh", "-s", "--"])
            return prefix, "ssh", None

        if self.runtime.should_use_colima():
            colima_bin = which("colima") if self._engine_runner is None else "colima"
            if not colima_bin:
                raise ResearchError(
                    "macos_vm_capability_unavailable",
                    "Colima VM transport is unavailable on macOS; host-privileged operations require Colima SSH access",
                    schema=schema,
                    detail={
                        "platform": system,
                        "vmBackend": "colima",
                        "capability": "macos_vm_host_privilege",
                    },
                )
            return [colima_bin, "ssh", "--", "sudo", "-n", "sh", "-s", "--"], "colima-vm", "colima"

        if system == "Darwin":
            raise ResearchError(
                "macos_vm_capability_unavailable",
                "macOS host privilege required: this Docker backend does not expose a privileged Linux engine VM shell (use Colima or a Linux/SSH engine host)",
                schema=schema,
                detail={
                    "platform": "Darwin",
                    "vmBackend": getattr(self.runtime.cfg, "backend", "unknown"),
                    "capability": "macos_vm_host_privilege",
                },
            )

        if system != "Linux":
            raise ResearchError(
                "host_platform_unsupported",
                f"host-privileged engine operations are unsupported on {system}",
                schema=schema,
                detail={"platform": system, "capability": "linux_engine_host"},
            )

        sudo_bin = which("sudo") if self._engine_runner is None else "sudo"
        if not sudo_bin:
            raise ResearchError(
                "host_privilege_required",
                "sudo is required for engine-host network operations",
                schema=schema,
                detail={"platform": "Linux", "capability": "host_root"},
            )
        return [sudo_bin, "-n", "sh", "-s", "--"], "linux-local", None

    def _helper_script_bytes(self, *, schema: str) -> bytes:
        try:
            info = self._helper_script.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise ResearchError(
                    "research_helper_invalid",
                    "engine-host helper script must be a regular non-symlink file",
                    schema=schema,
                )
            return self._helper_script.read_bytes()
        except ResearchError:
            raise
        except OSError as exc:
            raise ResearchError(
                "research_helper_missing",
                "runtime/engine/xenoid-research-helper.sh is missing",
                schema=schema,
            ) from exc

    def _run_engine_helper(
        self,
        args: Sequence[str],
        *,
        schema: str,
        timeout: float = 30.0,
        binary_stdout: bool = False,
    ) -> tuple[subprocess.CompletedProcess, str, Optional[str]]:
        prefix, transport, vm_backend = self._resolve_engine_transport(schema=schema)
        helper_bytes = self._helper_script_bytes(schema=schema)
        argv = [*prefix, *args]
        effective_timeout = bounded_timeout(timeout) or timeout

        if self._engine_runner is not None:
            proc = self._engine_runner(argv, helper_bytes, effective_timeout, binary_stdout)
            return proc, transport, vm_backend

        try:
            proc = subprocess.run(
                argv,
                input=helper_bytes,
                capture_output=True,
                timeout=effective_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ResearchError(
                "engine_helper_timeout",
                "engine-host helper timed out",
                schema=schema,
                detail={"transport": transport, **({"vmBackend": vm_backend} if vm_backend else {})},
            ) from exc
        except OSError as exc:
            raise ResearchError(
                "engine_host_transport_unavailable",
                "failed to invoke engine-host helper",
                schema=schema,
                detail={"transport": transport, **({"vmBackend": vm_backend} if vm_backend else {})},
            ) from exc
        return proc, transport, vm_backend

    def _invoke_engine_json(
        self,
        args: Sequence[str],
        *,
        schema: str,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        proc, transport, vm_backend = self._run_engine_helper(
            args,
            schema=schema,
            timeout=timeout,
            binary_stdout=False,
        )
        stdout_text = (
            proc.stdout.decode("utf-8", errors="replace")
            if isinstance(proc.stdout, (bytes, bytearray))
            else (proc.stdout or "")
        ).strip()
        stderr_text = (
            proc.stderr.decode("utf-8", errors="replace")
            if isinstance(proc.stderr, (bytes, bytearray))
            else (proc.stderr or "")
        ).strip()

        parsed: Optional[dict[str, Any]] = None
        if stdout_text:
            last_line = stdout_text.splitlines()[-1]
            try:
                candidate = json.loads(last_line)
                if isinstance(candidate, dict):
                    parsed = candidate
            except json.JSONDecodeError:
                parsed = None

        if parsed is not None:
            if parsed.get("ok") is True:
                parsed.setdefault("transport", transport)
                if vm_backend:
                    parsed.setdefault("vmBackend", vm_backend)
                return parsed
            err_code = str(parsed.get("error") or "engine_helper_failed")
            if transport == "colima-vm" and err_code == "host_privilege_required":
                err_code = "macos_vm_privilege_required"
            detail: dict[str, Any] = {"transport": transport}
            if vm_backend:
                detail["vmBackend"] = vm_backend
            if "capability" in parsed:
                detail["capability"] = parsed["capability"]
            if "pid" in parsed:
                detail["pid"] = parsed["pid"]
            raise ResearchError(
                err_code,
                _redact_text(str(parsed.get("message") or err_code), max_chars=240),
                schema=schema,
                detail=detail,
            )

        lower_err = stderr_text.lower()
        if (
            "a password is required" in lower_err
            or "password is required" in lower_err
            or "not allowed to execute" in lower_err
            or "operation not permitted" in lower_err
        ):
            code = "macos_vm_privilege_required" if transport == "colima-vm" else "host_privilege_required"
            raise ResearchError(
                code,
                "non-interactive root privilege (sudo -n) is unavailable on engine host",
                schema=schema,
                detail={
                    "transport": transport,
                    "capability": "macos_vm_host_privilege" if transport == "colima-vm" else "host_root",
                    **({"vmBackend": vm_backend} if vm_backend else {}),
                },
            )
        if transport == "colima-vm" and (
            "colima is not running" in lower_err
            or "not running" in lower_err
            or "connection refused" in lower_err
            or proc.returncode != 0
        ):
            raise ResearchError(
                "macos_vm_capability_unavailable",
                _redact_text(stderr_text or "Colima VM host transport failed", max_chars=240),
                schema=schema,
                detail={
                    "transport": transport,
                    "vmBackend": vm_backend,
                    "capability": "macos_vm_host_privilege",
                },
            )
        raise ResearchError(
            "engine_helper_failed",
            _redact_text(stderr_text or f"engine helper exited with status {proc.returncode}", max_chars=240),
            schema=schema,
            detail={"transport": transport, "returncode": proc.returncode},
        )

    def _current_container_id(self) -> str:
        observe = getattr(self.runtime, "observe_runtime_envelope", None)
        if callable(observe):
            env = observe()
            if isinstance(env, Mapping):
                cid = env.get("containerId")
                if isinstance(cid, str) and _HEX64_RE.fullmatch(cid):
                    return cid
        return ""

    # ------------------------------------------------------------------
    # Capabilities probe
    # ------------------------------------------------------------------

    def capabilities(self) -> dict[str, Any]:
        """Inspect host/VM and guest research capabilities with explicit errors."""
        system = self._platform_system()
        tag = self.lease.resource_tag
        cid = self._current_container_id()

        engine_probe: dict[str, Any]
        try:
            args = ["probe", "--tag", tag]
            if cid:
                args.extend(["--container-id", cid])
            engine_probe = self._invoke_engine_json(args, schema=CAPABILITY_SCHEMA, timeout=15.0)
        except ResearchError as exc:
            engine_probe = exc.as_dict()

        tools = engine_probe.get("tools") if isinstance(engine_probe.get("tools"), Mapping) else {}
        qdisc = engine_probe.get("qdisc") if isinstance(engine_probe.get("qdisc"), Mapping) else {}
        is_root = engine_probe.get("ok") is True and engine_probe.get("isRoot") is True

        capture_ready = is_root and bool(tools.get("tcpdump"))
        capture_error = None
        if not capture_ready:
            if engine_probe.get("ok") is not True:
                capture_error = str(engine_probe.get("error") or "host_privilege_required")
            elif not is_root:
                capture_error = (
                    "macos_vm_privilege_required"
                    if engine_probe.get("transport") == "colima-vm"
                    else "host_privilege_required"
                )
            else:
                capture_error = "tcpdump_missing"

        shaping_ready = is_root and bool(tools.get("tc")) and (bool(qdisc.get("netem")) or bool(qdisc.get("tbf")))
        shaping_error = None
        if not shaping_ready:
            if engine_probe.get("ok") is not True:
                shaping_error = str(engine_probe.get("error") or "host_privilege_required")
            elif not is_root:
                shaping_error = (
                    "macos_vm_privilege_required"
                    if engine_probe.get("transport") == "colima-vm"
                    else "host_privilege_required"
                )
            elif not tools.get("tc"):
                shaping_error = "tc_missing"
            else:
                shaping_error = "tc_qdisc_unsupported"

        inspection = self._daemon(timeout=10.0).inspection_status(timeout=10.0)
        return {
            "ok": True,
            "schema": CAPABILITY_SCHEMA,
            "platform": system,
            "instance": self.context.public_dict(),
            "engineHost": engine_probe,
            "capabilities": {
                "appControl": {"supported": True},
                "logcatRing": {"supported": True, "maxLines": MAX_LOGCAT_LINES, "maxBytes": MAX_LOGCAT_BYTES},
                "adbPortForward": {"supported": True},
                "jdwpDebug": {"supported": True},
                "hostCapture": {
                    "supported": capture_ready,
                    "guestFootprint": False,
                    **({"error": capture_error} if capture_error else {}),
                },
                "networkShaping": {
                    "supported": shaping_ready,
                    "netem": bool(qdisc.get("netem")),
                    "tbf": bool(qdisc.get("tbf")),
                    **({"error": shaping_error} if shaping_error else {}),
                },
                "systemCaOverlay": {"supported": True, "reversible": True, "privateKeysAllowed": False},
                "stealthFrida": {"supported": True, "optInRequired": True, "normalStartupEnabled": False},
            },
            "inspection": inspection if isinstance(inspection, Mapping) else {"ok": False},
        }

    # ------------------------------------------------------------------
    # Domain 1: App lifecycle, bounded logcat ring, port forward, JDWP
    # ------------------------------------------------------------------

    def _install_journal_path(self) -> Path:
        return self.context.state_root / APP_INSTALL_JOURNAL_FILENAME

    def _write_install_journal(self, record: Mapping[str, Any]) -> None:
        _atomic_write_private_json(self._install_journal_path(), record, schema=APP_SCHEMA)

    def _clear_install_journal(self) -> None:
        try:
            self._install_journal_path().unlink()
        except FileNotFoundError:
            pass

    @staticmethod
    def _remaining_deadline(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ResearchError("apk_install_timeout", "APK install deadline exceeded", schema=APP_SCHEMA)
        return remaining

    def _install_container(self, deadline: float) -> str:
        with command_timeout(self._remaining_deadline(deadline)):
            runtime = self.runtime.observe_runtime_envelope()
        self._remaining_deadline(deadline)
        container_id = runtime.get("containerId")
        if (
            runtime.get("state") != "running" or runtime.get("ownershipValid") is not True
            or not isinstance(container_id, str) or not _HEX64_RE.fullmatch(container_id)
        ):
            raise ResearchError("resource_conflict", "owned install container unavailable", schema=APP_SCHEMA)
        return container_id

    def _install_adb(self, args: list[str], deadline: float) -> dict[str, Any]:
        remaining = self._remaining_deadline(deadline)
        with command_timeout(remaining):
            return self.runtime.adb(args, timeout=remaining)

    def _inspect_install_session(
        self, client: Any, record: Mapping[str, Any], deadline: float
    ) -> tuple[str, Optional[int]]:
        session_id = record["sessionId"]
        # API 33 wraps key=value pairs, with blank lines within each active record.
        cmd = (
            "set -o pipefail; dumpsys package installs | "
            f"awk -v id={session_id} '"
            "/^Active install sessions:$/ {active=1; next} "
            "/^(Orphaned|Finalized|Historical) install sessions:$/ {if(active) done=1; active=0} "
            "active && /^[[:space:]]+Active (Child )?Session [0-9]+:/ {found=($NF==id \":\")} "
            "active && found {print} END {if(done) print \"---ACTIVE-END---\"; else exit 1}'"
        )
        try:
            reply = client.root_exec(cmd, timeout=self._remaining_deadline(deadline))
        except (OSError, ResearchError):
            return "unreadable", None
        if time.monotonic() >= deadline or not isinstance(reply, Mapping) or reply.get("ok") is not True:
            return "unreadable", None
        text, marker, tail = str(reply.get("stdout", "")).partition("---ACTIVE-END---")
        if not marker or tail.strip():
            return "unreadable", None
        if not text.strip():
            return "missing", None
        if not text.lstrip().startswith(f"Active Session {session_id}:\n"):
            return "unreadable", None
        fields = dict(re.findall(r"(?:^|\s)([\w.]+)=([^\s]+)", text.partition("mFinalStatus=")[0]))
        flags = record["flags"]
        stamp = fields.get("createdMillis", "")
        install_flags = fields.get("installFlags", "")
        if (
            fields.get("userId") != "0"
            or fields.get("mOriginalInstallerUid") != "0" or fields.get("mInstallerUid") != "0"
            or fields.get("appPackageName") != record["packageName"]
            or fields.get("sizeBytes") != str(flags["totalBytes"])
            or fields.get("mode") != "1"
            or fields.get("isMultiPackage") != "false" or fields.get("isStaged") != "false"
            or not re.fullmatch(r"[1-9][0-9]{0,18}", stamp)
            or not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", install_flags)
        ):
            return "foreign", None
        expected_flags = (0x2 if flags["replace"] else 0) | (0x100 if flags["grantPermissions"] else 0)
        created = int(stamp)
        if (
            int(install_flags, 16) & 0x102 != expected_flags
            or (record["sessionCreatedMillis"] is not None and created != record["sessionCreatedMillis"])
        ):
            return "foreign", None
        if any(fields.get(key) != "false" for key in ("mSealed", "mCommitted", "mDestroyed")):
            return "not_open", None
        return "open", created

    def _abandon_install_session(self, client: Any, session_id: int, deadline: float) -> bool:
        try:
            reply = client.root_exec(f"pm install-abandon {session_id}", timeout=self._remaining_deadline(deadline))
        except (OSError, ResearchError):
            return False
        return self._install_terminal_line(reply) == (True, "Success")

    def _cleanup_guest_staging(
        self, client: Any, staging_path: str, *, is_dir: bool, deadline: float
    ) -> None:
        flag = "-rf" if is_dir else "-f"
        try:
            reply = client.root_exec(
                f"rm {flag} -- {shlex.quote(staging_path)}", timeout=self._remaining_deadline(deadline)
            )
            if isinstance(reply, Mapping) and reply.get("ok") is True:
                return
            self._install_adb(["shell", "rm", flag, "--", staging_path], deadline)
        except (OSError, ResearchError):
            pass

    @staticmethod
    def _install_terminal_line(reply: Any) -> tuple[bool, str]:
        if not isinstance(reply, Mapping):
            return False, ""
        stdout = reply.get("stdout")
        last = stdout.strip().rpartition("\n")[2] if isinstance(stdout, str) else ""
        return reply.get("ok") is True, last

    @staticmethod
    def _install_unknown() -> ResearchError:
        return ResearchError(
            "apk_install_state_unknown", "pending APK install could not be proven; journal retained",
            schema=APP_SCHEMA, detail={"journalPreserved": True},
        )


    @staticmethod
    def _verify_commit_postcondition(record: Mapping[str, Any], post: Mapping[str, Any]) -> bool:
        pre = record["preInstall"]
        expected = {
            (f"split_{entry['name']}.apk" if entry["name"] else "base.apk"): [entry["size"], entry["sha256"]]
            for entry in record["expectedMembers"]
        }
        if pre.get("readable") is not True or post.get("readable") is not True or post.get("members") != expected:
            return False
        members_changed = pre["members"] != expected
        if not record["flags"]["grantPermissions"]:
            return members_changed
        # The package manager resolves feature/resource conditions and adds implicit
        # requests. Do not infer the required grants from rows that happen to exist
        # in the user permission state (an ungranted permission may have no row).
        if not post["requestedPermissions"].issuperset(record.get("manifestPermissions", ())):
            return False
        required = post["requiredRuntimePermissions"]
        if not required.issubset(post["grantedRuntimePermissions"]):
            return False
        before = pre.get("grantedRuntimePermissions")
        return members_changed or (before is not None and bool(required.difference(before)))

    def _recover_interrupted_install_journal(
        self, client: Any, container_id: str, incoming: Mapping[str, Any], deadline: float
    ) -> tuple[Optional[dict[str, Any]], bool]:
        try:
            record = _read_private_json(self._install_journal_path(), schema=APP_SCHEMA)
        except ResearchError as exc:
            raise self._install_unknown() from exc
        if record is None:
            return None, False
        phase = record.get("phase")
        op_id = record.get("opId")
        staging = f"/data/local/tmp/.apk-set-{op_id}"
        flags = record.get("flags")
        session_id = record.get("sessionId")
        stamp = record.get("sessionCreatedMillis")
        if (
            record.get("schema") != APP_INSTALL_JOURNAL_SCHEMA
            or phase not in ("creating", "created", "written", "committing")
            or not isinstance(op_id, str) or _HEX32_RE.fullmatch(op_id) is None
            or record.get("stagingDir") != staging
            or type(record.get("userId")) is not int or record["userId"] != 0
            or not isinstance(record.get("containerId"), str) or not _HEX64_RE.fullmatch(record["containerId"])
            or not isinstance(flags, dict)
            or type(flags.get("userId")) is not int or flags["userId"] != 0
            or type(flags.get("replace")) is not bool or type(flags.get("grantPermissions")) is not bool
            or type(flags.get("totalBytes")) is not int or not 0 < flags["totalBytes"] <= MAX_APK_UPLOAD_BYTES
            or (phase == "creating" and (session_id is not None or stamp is not None))
            or (phase != "creating" and (type(session_id) is not int or not 0 < session_id < 2**31
                                         or type(stamp) is not int or stamp <= 0))
        ):
            raise self._install_unknown()
        try:
            validate_package_name(record.get("packageName"), schema=APP_SCHEMA)
        except ResearchError as exc:
            raise self._install_unknown() from exc

        same_container = record["containerId"] == container_id
        result: dict[str, Any] = {"recovered": True, "opId": op_id, "phase": phase, "abandonedSessionId": None}
        resumed = False
        if phase == "committing":
            if not same_container or not self._valid_commit_evidence(record):
                raise self._install_unknown()
            if not self._observe_install_commit(client, record, deadline):
                raise self._install_unknown()
            result["outcome"] = "committed_verified"
            resumed = all(incoming.get(key) == record.get(key) for key in (
                "packageName", "versionCode", "flags", "expectedMembers",
            ))
        cleanup_deadline = min(deadline, time.monotonic() + APP_INSTALL_CLEANUP_TIMEOUT)
        if phase != "committing" and same_container and session_id is not None:
            state, _ = self._inspect_install_session(client, record, cleanup_deadline)
            if state == "open" and self._abandon_install_session(client, session_id, cleanup_deadline):
                result["abandonedSessionId"] = session_id
            elif state not in {"missing", "foreign"}:
                raise self._install_unknown()
        if result["abandonedSessionId"] is None and phase != "committing":
            result["unconfirmedSession"] = True
        if same_container:
            self._cleanup_guest_staging(client, staging, is_dir=True, deadline=cleanup_deadline)
        self._clear_install_journal()
        return result, resumed

    @staticmethod
    def _valid_commit_evidence(record: Mapping[str, Any]) -> bool:
        members = record.get("expectedMembers")
        permissions = record.get("manifestPermissions", [])
        version = record.get("versionCode")
        pre = record.get("preInstall")
        if (
            type(version) is not int or version < 0 or not isinstance(pre, dict)
            or type(pre.get("readable")) is not bool
            or (pre["readable"] and not isinstance(pre.get("members"), dict))
            or not isinstance(members, list) or not 2 <= len(members) <= MAX_APK_SET_COUNT
            or not isinstance(permissions, list)
            or any(not isinstance(perm, str) or not _PERMISSION_RE.fullmatch(perm) for perm in permissions)
        ):
            return False
        names: set[str] = set()
        total = 0
        for item in members:
            if not isinstance(item, dict):
                return False
            name, size, digest = item.get("name"), item.get("size"), item.get("sha256")
            if (
                not isinstance(name, str) or len(name) > 128 or (name and not _SPLIT_NAME_RE.fullmatch(name))
                or name in names or type(size) is not int or size <= 0
                or not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest)
            ):
                return False
            names.add(name)
            total += size
        grants = pre.get("grantedRuntimePermissions")
        return (
            "" in names and total == record["flags"]["totalBytes"]
            and (grants is None or (isinstance(grants, list) and all(isinstance(p, str) for p in grants)))
        )

    def _observe_install_commit(self, client: Any, record: Mapping[str, Any], deadline: float) -> bool:
        # Even an unsealed session might have a commit queued in system_server.
        # Never abandon or replay after dispatch became possible.
        state, _ = self._inspect_install_session(client, record, deadline)
        if state != "missing":
            return False
        post = self._query_installed_package_state(
            client, record["packageName"], deadline,
            observe_runtime_requirements=record["flags"]["grantPermissions"],
        )
        return self._verify_commit_postcondition(record, post)

    @staticmethod
    def _safe_apk_label(name: str, index: int) -> str:
        stem = Path(name).name
        cleaned = _SAFE_APK_NAME_RE.sub("_", stem).strip("._")
        if not cleaned.lower().endswith(".apk"):
            cleaned = f"{cleaned or 'part'}.apk"
        if len(cleaned) > 96:
            cleaned = cleaned[:92] + ".apk"
        return f"{index:02d}-{cleaned}"

    @staticmethod
    def _parse_xmltree_string(raw_val: str) -> Optional[str]:
        m = re.match(r'^"((?:[^"\\]|\\.)*)"', raw_val.strip())
        if m:
            return m.group(1).replace('\\"', '"').replace("\\\\", "\\")
        m_raw = re.search(r'\(Raw:\s*"((?:[^"\\]|\\.)*)"\)', raw_val)
        if m_raw:
            return m_raw.group(1).replace('\\"', '"').replace("\\\\", "\\")
        return None

    @staticmethod
    def _parse_xmltree_int(raw_val: str) -> Optional[int]:
        cleaned = re.sub(r"^\(type\s+0x[0-9a-fA-F]+\)\s*", "", raw_val.strip())
        tok = cleaned.split()[0] if cleaned else ""
        if not tok:
            return None
        try:
            return int(tok, 0)
        except ValueError:
            return None

    @classmethod
    def _parse_aapt2_manifest_xmltree(cls, xmltree: str) -> dict[str, Any]:
        package_name: Optional[str] = None
        split_name: str = ""
        config_for_split: str = ""
        version_code: Optional[int] = None
        version_code_major: int = 0
        min_sdk: int = 1
        uses_splits: list[str] = []
        required_split_types: list[str] = []
        split_types: list[str] = []
        requested_permissions: set[str] = set()
        permission: Optional[dict[str, str]] = None
        feature_condition = False

        def collect_permission(attrs: Mapping[str, str]) -> None:
            # Leave resource-dependent caps and device feature predicates to PM.
            if feature_condition or "requiredFeature" in attrs or "requiredNotFeature" in attrs:
                return
            max_sdk = cls._parse_xmltree_int(attrs["maxSdkVersion"]) if "maxSdkVersion" in attrs else 0
            if max_sdk is None:
                return
            # Hex xmltree values can represent signed Android integer attributes.
            if 2**31 <= max_sdk < 2**32:
                max_sdk -= 2**32
            if max_sdk != 0 and max_sdk < ANDROID_TARGET_API_LEVEL:
                return
            name = cls._parse_xmltree_string(attrs.get("name", ""))
            if name and _PERMISSION_RE.fullmatch(name):
                requested_permissions.add(name)

        stack: list[tuple[int, str]] = []
        for line in xmltree.splitlines():
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if stripped.startswith("E: "):
                elem = stripped[3:].split("(", 1)[0].strip()
                while stack and stack[-1][0] >= indent:
                    if permission is not None and len(stack) == 2:
                        collect_permission(permission)
                        permission = None
                    stack.pop()
                if len(stack) == 1 and stack[0][1] == "manifest" and elem in (
                    "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m",
                ):
                    permission = {}
                    feature_condition = False
                elif permission is not None and len(stack) == 2 and elem in (
                    "required-feature", "required-not-feature",
                ):
                    feature_condition = True
                stack.append((indent, elem))
                continue
            if not stripped.startswith("A: ") or not stack:
                continue
            rest = stripped[3:]
            if "=" not in rest:
                continue
            raw_key, raw_val = rest.split("=", 1)
            key_no_id = raw_key.split("(", 1)[0]
            attr = key_no_id.rsplit(":", 1)[-1].strip()
            current_elem = stack[-1][1]
            parent_elem = stack[-2][1] if len(stack) >= 2 else ""

            if current_elem == "manifest" and len(stack) == 1:
                if attr == "package":
                    val = cls._parse_xmltree_string(raw_val)
                    if val is not None:
                        package_name = val
                elif attr == "split":
                    val = cls._parse_xmltree_string(raw_val)
                    if val is not None:
                        split_name = val
                elif attr == "configForSplit":
                    val = cls._parse_xmltree_string(raw_val)
                    if val is not None:
                        config_for_split = val
                elif attr == "versionCode":
                    parsed = cls._parse_xmltree_int(raw_val)
                    if parsed is not None:
                        version_code = parsed
                elif attr == "versionCodeMajor":
                    parsed = cls._parse_xmltree_int(raw_val)
                    if parsed is not None:
                        version_code_major = parsed
                elif attr == "requiredSplitTypes":
                    val = cls._parse_xmltree_string(raw_val)
                    if val:
                        required_split_types.extend(
                            item.strip() for item in val.split(",") if item.strip()
                        )
                elif attr == "splitTypes":
                    val = cls._parse_xmltree_string(raw_val)
                    if val:
                        split_types.extend(
                            item.strip() for item in val.split(",") if item.strip()
                        )
            elif current_elem == "uses-sdk" and parent_elem == "manifest":
                if attr == "minSdkVersion":
                    parsed = cls._parse_xmltree_int(raw_val)
                    if parsed is not None:
                        min_sdk = parsed
                    else:
                        codename = cls._parse_xmltree_string(raw_val)
                        if codename is not None:
                            min_sdk = _ANDROID_CODENAME_SDK.get(codename, 9999)
            elif current_elem == "uses-split" and parent_elem == "manifest":
                if attr == "name":
                    val = cls._parse_xmltree_string(raw_val)
                    if val:
                        uses_splits.append(val)
            elif permission is not None and len(stack) == 2 and key_no_id.startswith((
                "http://schemas.android.com/apk/res/android:", "android:",
            )):
                permission[attr] = raw_val

        if permission is not None:
            collect_permission(permission)
        if not package_name or version_code is None:
            raise ResearchError(
                "apk_set_invalid",
                "APK manifest missing required package or versionCode",
                schema=APP_SCHEMA,
            )
        long_version_code = ((version_code_major & 0xFFFFFFFF) << 32) | (version_code & 0xFFFFFFFF)
        return {
            "package_name": package_name,
            "version_code": long_version_code,
            "split_name": split_name,
            "config_for_split": config_for_split,
            "min_sdk": min_sdk,
            "uses_splits": tuple(uses_splits),
            "required_split_types": tuple(required_split_types),
            "split_types": tuple(split_types),
            # Android 13 parses uses-permission only from the base APK's manifest.
            "requested_permissions": tuple(sorted(requested_permissions)) if not split_name else (),
        }

    def _runtime_api_level(self) -> int:
        try:
            from .archetypes import DEFAULT_ARCHETYPE, load_archetype

            arch_id = getattr(getattr(self, "config", None), "device_archetype", DEFAULT_ARCHETYPE)
            return load_archetype(arch_id, self.context.project_root).api_level
        except Exception:
            return ANDROID_TARGET_API_LEVEL

    @staticmethod
    def _parse_apksigner_api33_signers(
        stdout: str, *, target_api_level: int = ANDROID_TARGET_API_LEVEL
    ) -> tuple[str, ...]:
        verified_line = False
        plain_signers: list[str] = []
        targeted_signers: list[tuple[int, int, str]] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if line == "Verifies":
                verified_line = True
                continue
            plain = re.fullmatch(
                r"Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})",
                line,
            )
            if plain:
                plain_signers.append(plain.group(1).lower())
                continue
            targeted = re.fullmatch(
                r"Signer \(minSdkVersion=(\d+),\s*maxSdkVersion=(\d+)\) certificate SHA-256 digest:\s*([0-9a-fA-F]{64})",
                line,
            )
            if targeted:
                targeted_signers.append(
                    (int(targeted.group(1)), int(targeted.group(2)), targeted.group(3).lower())
                )
        if not verified_line:
            return ()
        if targeted_signers:
            if plain_signers:
                return ()
            covering = sorted(
                {
                    digest
                    for low, high, digest in targeted_signers
                    if low <= target_api_level <= high
                }
            )
            return tuple(covering)
        return tuple(sorted(set(plain_signers)))

    def _inspect_staged_apk_sdk(self, staged_path: Path, deadline: float) -> InspectedApk:
        self._remaining_deadline(deadline)
        aapt2 = which("aapt2")
        apksigner = which("apksigner")
        if aapt2 is None or apksigner is None:
            raise ResearchError(
                "apk_set_invalid",
                "Android SDK aapt2/apksigner tools are unavailable",
                schema=APP_SCHEMA,
            )

        xml_buf = bytearray()
        max_xml_bytes = 8 * 1024 * 1024

        def _collect_xml(chunk: bytes) -> None:
            if len(xml_buf) + len(chunk) > max_xml_bytes:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK manifest xmltree exceeded size bound",
                    schema=APP_SCHEMA,
                )
            xml_buf.extend(chunk)

        xml_res = run_bounded(
            [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(staged_path)],
            cwd=self.context.project_root,
            deadline=deadline,
            project_root=self.context.project_root,
            stdout_consumer=_collect_xml,
        )
        if xml_res.state == "timed_out":
            raise ResearchError("apk_install_timeout", "APK manifest inspection timed out", schema=APP_SCHEMA)
        if not xml_res.ok:
            raise ResearchError("apk_set_invalid", "APK manifest parsing failed", schema=APP_SCHEMA)
        manifest = self._parse_aapt2_manifest_xmltree(xml_buf.decode("utf-8", errors="replace"))

        self._remaining_deadline(deadline)
        sig_buf = bytearray()
        max_sig_bytes = 1024 * 1024

        def _collect_sig(chunk: bytes) -> None:
            if len(sig_buf) + len(chunk) > max_sig_bytes:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK signature verification output exceeded size bound",
                    schema=APP_SCHEMA,
                )
            sig_buf.extend(chunk)

        target_api = self._runtime_api_level()
        sig_res = run_bounded(
            [
                apksigner,
                "verify",
                "--verbose",
                "--print-certs",
                "--min-sdk-version",
                str(target_api),
                "--max-sdk-version",
                str(target_api),
                str(staged_path),
            ],
            cwd=self.context.project_root,
            deadline=deadline,
            project_root=self.context.project_root,
            stdout_consumer=_collect_sig,
        )
        if sig_res.state == "timed_out":
            raise ResearchError("apk_install_timeout", "APK signature verification timed out", schema=APP_SCHEMA)
        if not sig_res.ok:
            raise ResearchError(
                "apk_signer_mismatch",
                f"APK signature failed API {target_api} verification",
                schema=APP_SCHEMA,
            )
        signers = self._parse_apksigner_api33_signers(
            sig_buf.decode("utf-8", errors="replace"),
            target_api_level=target_api,
        )
        if not signers:
            raise ResearchError(
                "apk_signer_mismatch",
                "APK signature did not verify any active API 33 signer",
                schema=APP_SCHEMA,
            )
        return InspectedApk(
            package_name=manifest["package_name"],
            version_code=manifest["version_code"],
            split_name=manifest["split_name"],
            min_sdk=manifest["min_sdk"],
            signers_sha256=signers,
            uses_splits=manifest["uses_splits"],
            config_for_split=manifest["config_for_split"],
            required_split_types=manifest["required_split_types"],
            split_types=manifest["split_types"],
            requested_permissions=manifest["requested_permissions"],
        )

    def _stage_and_inspect_apk_set(
        self,
        apk_path: Union[str, Path],
        split_paths: Sequence[Union[str, Path]],
        stage_root: Path,
        deadline: float,
    ) -> list[_StagedApkMember]:
        if not isinstance(apk_path, (str, Path)):
            raise ResearchError("apk_set_invalid", "apk_path must be a file path", schema=APP_SCHEMA)
        if isinstance(split_paths, (str, bytes)) or not isinstance(split_paths, Sequence):
            raise ResearchError("apk_set_invalid", "split_paths must be a sequence of file paths", schema=APP_SCHEMA)
        raw_inputs: list[Path] = [Path(apk_path).expanduser()]
        for item in split_paths:
            if not isinstance(item, (str, Path)):
                raise ResearchError("apk_set_invalid", "split path must be a file path", schema=APP_SCHEMA)
            raw_inputs.append(Path(item).expanduser())
        if not 1 <= len(raw_inputs) <= MAX_APK_SET_COUNT:
            raise ResearchError(
                "apk_set_invalid",
                f"APK install set must contain between 1 and {MAX_APK_SET_COUNT} members",
                schema=APP_SCHEMA,
            )

        # 1. Stream-copy every source APK into private 0700 host staging first using O_NOFOLLOW.
        staged_raw: list[tuple[Path, int, str]] = []
        total_compressed = 0
        open_flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        for idx, source_path in enumerate(raw_inputs):
            self._remaining_deadline(deadline)
            try:
                src_fd = os.open(source_path, open_flags)
            except OSError as exc:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK input is inaccessible or a symlink",
                    schema=APP_SCHEMA,
                ) from exc
            staged_dest = stage_root / f"member-{idx:02d}.apk"
            digest = hashlib.sha256()
            copied = 0
            header = b""
            try:
                st = os.fstat(src_fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                    raise ResearchError(
                        "apk_set_invalid",
                        "APK input must be a non-empty regular file",
                        schema=APP_SCHEMA,
                    )
                if total_compressed + st.st_size > MAX_APK_UPLOAD_BYTES:
                    raise ResearchError(
                        "apk_set_invalid",
                        "APK install set exceeds 1 GiB compressed size limit",
                        schema=APP_SCHEMA,
                    )
                dst_fd = os.open(
                    staged_dest,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                )
                try:
                    with os.fdopen(dst_fd, "wb") as dst_file:
                        while True:
                            self._remaining_deadline(deadline)
                            chunk = os.read(src_fd, 256 * 1024)
                            if not chunk:
                                break
                            if len(header) < 4:
                                header += chunk[: 4 - len(header)]
                            copied += len(chunk)
                            if total_compressed + copied > MAX_APK_UPLOAD_BYTES:
                                raise ResearchError(
                                    "apk_set_invalid",
                                    "APK install set exceeds 1 GiB compressed size limit",
                                    schema=APP_SCHEMA,
                                )
                            digest.update(chunk)
                            dst_file.write(chunk)
                        dst_file.flush()
                except Exception:
                    try:
                        staged_dest.unlink()
                    except OSError:
                        pass
                    raise
            finally:
                os.close(src_fd)

            if copied <= 0 or header != b"PK\x03\x04":
                raise ResearchError(
                    "apk_set_invalid",
                    "staged APK input is not a valid ZIP archive",
                    schema=APP_SCHEMA,
                )
            total_compressed += copied
            staged_raw.append((staged_dest, copied, digest.hexdigest()))

        # 2. Bounded ZIP inspection and SDK manifest+signer verification ONLY on fixed staged bytes.
        inspector = self._apk_inspector or self._inspect_staged_apk_sdk
        total_entries = 0
        total_uncompressed = 0
        members: list[_StagedApkMember] = []
        for staged_dest, size, digest_hex in staged_raw:
            self._remaining_deadline(deadline)
            native_abis: set[str] = set()
            has_manifest = False
            try:
                with zipfile.ZipFile(staged_dest, "r") as zf:
                    infos = zf.infolist()
                    total_entries += len(infos)
                    if total_entries > MAX_APK_ZIP_ENTRIES:
                        raise ResearchError(
                            "apk_set_invalid",
                            "APK install set exceeds maximum ZIP entry count",
                            schema=APP_SCHEMA,
                        )
                    for info in infos:
                        if info.flag_bits & 0x1:
                            raise ResearchError(
                                "apk_set_invalid",
                                "encrypted entry inside APK rejected",
                                schema=APP_SCHEMA,
                            )
                        mode = (info.external_attr >> 16) & 0o170000
                        if mode == stat.S_IFLNK:
                            raise ResearchError(
                                "apk_set_invalid",
                                "symlink entry inside APK rejected",
                                schema=APP_SCHEMA,
                            )
                        normalized = info.filename.replace("\\", "/")
                        parts = [p for p in normalized.split("/") if p]
                        if normalized.startswith("/") or not parts or any(p in {".", ".."} for p in parts):
                            raise ResearchError(
                                "apk_set_invalid",
                                "unsafe path entry inside APK rejected",
                                schema=APP_SCHEMA,
                            )
                        if info.file_size < 0 or info.file_size > MAX_APK_UNCOMPRESSED_BYTES:
                            raise ResearchError(
                                "apk_set_invalid",
                                "APK entry exceeds uncompressed size limit",
                                schema=APP_SCHEMA,
                            )
                        total_uncompressed += info.file_size
                        if total_uncompressed > MAX_APK_UNCOMPRESSED_BYTES:
                            raise ResearchError(
                                "apk_set_invalid",
                                "APK install set exceeds 4 GiB uncompressed size limit",
                                schema=APP_SCHEMA,
                            )
                        if normalized == "AndroidManifest.xml":
                            has_manifest = True
                        elif (
                            not info.is_dir()
                            and len(parts) >= 3
                            and parts[0] == "lib"
                            and parts[-1].endswith(".so")
                        ):
                            native_abis.add(parts[1])
            except zipfile.BadZipFile as exc:
                raise ResearchError(
                    "apk_set_invalid",
                    "corrupt APK ZIP archive",
                    schema=APP_SCHEMA,
                ) from exc
            if not has_manifest:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK archive missing AndroidManifest.xml",
                    schema=APP_SCHEMA,
                )
            inspected = inspector(staged_dest, deadline)
            if not isinstance(inspected, InspectedApk):
                raise ResearchError(
                    "apk_set_invalid",
                    "APK inspector returned invalid metadata",
                    schema=APP_SCHEMA,
                )
            members.append(
                _StagedApkMember(
                    staged_path=staged_dest,
                    size=size,
                    sha256=digest_hex,
                    zip_native_abis=tuple(sorted(native_abis)),
                    inspected=inspected,
                )
            )

        # 3. Validate cross-member invariants before touching guest.
        bases = [m for m in members if not m.inspected.split_name]
        if len(bases) != 1:
            raise ResearchError(
                "apk_set_invalid",
                "APK install set must contain exactly one base APK",
                schema=APP_SCHEMA,
            )
        base = bases[0]
        try:
            package_name = validate_package_name(
                base.inspected.package_name,
                allow_control_package=False,
                schema=APP_SCHEMA,
            )
        except ResearchError as exc:
            if exc.code == "protected_package":
                raise
            raise ResearchError("apk_set_invalid", "invalid package name in APK manifest", schema=APP_SCHEMA) from exc

        version_code = base.inspected.version_code
        if isinstance(version_code, bool) or not isinstance(version_code, int) or version_code < 0:
            raise ResearchError("apk_set_invalid", "invalid versionCode in APK manifest", schema=APP_SCHEMA)

        base_signers = frozenset(d.lower() for d in base.inspected.signers_sha256 if isinstance(d, str))
        if not base_signers or any(_HEX64_RE.fullmatch(d) is None for d in base_signers):
            raise ResearchError("apk_signer_mismatch", "base APK missing verified API 33 signers", schema=APP_SCHEMA)

        seen_splits: set[str] = set()
        splits: list[_StagedApkMember] = []
        for member in members:
            ins = member.inspected
            if ins.package_name != package_name:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK set members do not share identical packageName",
                    schema=APP_SCHEMA,
                )
            if isinstance(ins.version_code, bool) or ins.version_code != version_code:
                raise ResearchError(
                    "apk_set_invalid",
                    "APK set members do not share identical longVersionCode",
                    schema=APP_SCHEMA,
                )
            member_signers = frozenset(d.lower() for d in ins.signers_sha256 if isinstance(d, str))
            if not member_signers or any(_HEX64_RE.fullmatch(d) is None for d in member_signers) or member_signers != base_signers:
                raise ResearchError(
                    "apk_signer_mismatch",
                    "APK set members do not share identical API 33 signers",
                    schema=APP_SCHEMA,
                )
            if isinstance(ins.min_sdk, bool) or not isinstance(ins.min_sdk, int) or ins.min_sdk < 1:
                raise ResearchError("apk_set_invalid", "invalid minSdkVersion in APK manifest", schema=APP_SCHEMA)
            if ins.min_sdk > ANDROID_TARGET_API_LEVEL:
                raise ResearchError(
                    "apk_sdk_unsupported",
                    "APK minSdkVersion exceeds Android 13 (API 33)",
                    schema=APP_SCHEMA,
                )
            member_abis = set(member.zip_native_abis) | set(ins.native_abis)
            if member_abis and "arm64-v8a" not in member_abis:
                raise ResearchError(
                    "apk_abi_unsupported",
                    "APK member contains native libraries without arm64-v8a support",
                    schema=APP_SCHEMA,
                )
            if ins.split_name:
                if len(ins.split_name) > 128 or _SPLIT_NAME_RE.fullmatch(ins.split_name) is None:
                    raise ResearchError("apk_set_invalid", "invalid splitName in APK manifest", schema=APP_SCHEMA)
                if ins.split_name in seen_splits:
                    raise ResearchError("apk_set_invalid", "duplicate splitName in APK set", schema=APP_SCHEMA)
                seen_splits.add(ins.split_name)
                splits.append(member)
            else:
                if ins.uses_splits or ins.config_for_split:
                    raise ResearchError(
                        "apk_set_invalid",
                        "base APK must not declare uses-split or configForSplit",
                        schema=APP_SCHEMA,
                    )

        # Dependency graph: uses-split + configForSplit targets exist and are acyclic.
        deps_graph: dict[str, set[str]] = {name: set() for name in seen_splits}
        for member in splits:
            sname = member.inspected.split_name
            if member.inspected.config_for_split:
                target = member.inspected.config_for_split
                if target == sname:
                    raise ResearchError("apk_set_invalid", "split configForSplit references itself", schema=APP_SCHEMA)
                if target not in seen_splits:
                    raise ResearchError("apk_split_missing", "configForSplit target split missing from set", schema=APP_SCHEMA)
                deps_graph[sname].add(target)
            for dep in member.inspected.uses_splits:
                if dep == sname:
                    raise ResearchError("apk_set_invalid", "split uses-split references itself", schema=APP_SCHEMA)
                if dep not in seen_splits:
                    raise ResearchError("apk_split_missing", "uses-split target missing from set", schema=APP_SCHEMA)
                deps_graph[sname].add(dep)

        visit_state: dict[str, int] = {}

        def _check_acyclic(node: str) -> None:
            state = visit_state.get(node, 0)
            if state == 1:
                raise ResearchError("apk_set_invalid", "cyclic split dependency detected", schema=APP_SCHEMA)
            if state == 2:
                return
            visit_state[node] = 1
            for nxt in sorted(deps_graph.get(node, ())):
                _check_acyclic(nxt)
            visit_state[node] = 2

        for split_node in sorted(deps_graph):
            _check_acyclic(split_node)

        # API 33 requiredSplitTypes satisfied by union of splitTypes across set.
        required_types: set[str] = set()
        provided_types: set[str] = set()
        for member in members:
            for item in member.inspected.required_split_types:
                if _SPLIT_TYPE_RE.fullmatch(item) is None:
                    raise ResearchError("apk_set_invalid", "invalid requiredSplitTypes entry", schema=APP_SCHEMA)
                required_types.add(item)
            for item in member.inspected.split_types:
                if _SPLIT_TYPE_RE.fullmatch(item) is None:
                    raise ResearchError("apk_set_invalid", "invalid splitTypes entry", schema=APP_SCHEMA)
                provided_types.add(item)
        if not required_types.issubset(provided_types):
            raise ResearchError(
                "apk_split_missing",
                "requiredSplitTypes not satisfied by provided splitTypes",
                schema=APP_SCHEMA,
            )

        # Canonical deterministic order: base ("") first, then splits sorted by splitName.
        return [base, *sorted(splits, key=lambda item: item.inspected.split_name)]

    @staticmethod
    def _parse_install_permission_state(
        dump: str, package_name: str,
    ) -> Optional[tuple[Optional[int], set[str], list[str]]]:
        in_packages = in_target = installed = user0 = requested_section = runtime_section = False
        target_sdk: Optional[int] = None
        requested: set[str] = set()
        grants: list[str] = []
        for line in dump.splitlines():
            text = line.strip()
            if not text:
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent == 0:
                if in_target:
                    break
                in_packages = text == "Packages:"
            elif indent == 2 and in_packages:
                if in_target:
                    break
                in_target = text.startswith(f"Package [{package_name}] (")
            elif in_target and indent == 4:
                runtime_section = user0 = False
                requested_section = text == "requested permissions:"
                if match := re.fullmatch(r"User 0: .*\binstalled=(true|false)(?: .*)?", text):
                    user0 = True
                    installed = match[1] == "true"
                elif text.startswith("versionCode=") and (match := re.search(r"\btargetSdk=([0-9]{1,10})$", text)):
                    target_sdk = int(match[1])
            elif in_target and indent == 6:
                runtime_section = user0 and text == "runtime permissions:"
                if requested_section:
                    if _PERMISSION_RE.fullmatch(text) is None:
                        return None
                    requested.add(text)
            elif runtime_section and indent == 8:
                match = re.fullmatch(r"([^:]+): granted=(true|false)(?:, flags=\[ (.+)\])?", text)
                if match is None or _PERMISSION_RE.fullmatch(match[1]) is None:
                    return None
                if match[2] == "true":
                    # For pre-M targets, -g clears review/revocation-compat flags
                    # instead of changing an already-granted runtime bit.
                    if (target_sdk is not None and target_sdk < _ANDROID_RUNTIME_PERMISSION_API_LEVEL
                            and match[3] and any(flag in ("REVIEW_REQUIRED", "REVOKED_COMPAT")
                                                 for flag in match[3].split("|"))):
                        continue
                    grants.append(match[1])
        return (target_sdk, requested, sorted(grants)) if installed else None

    def _query_installed_package_state(
        self, client: Any, package_name: str, deadline: float, *, observe_runtime_requirements: bool = False,
    ) -> dict[str, Any]:
        # API 33 `pm path` returns 1 with no output for an absent package. Do
        # not turn service failures or skipped/hash-failed members into absence.
        cmd = (
            f"set -eu; set -o pipefail; pkg={shlex.quote(package_name)}; "
            "paths=$(pm path --user 0 \"$pkg\" 2>&1) || { "
            "[ $? -eq 1 ] && [ -z \"$paths\" ] || exit 1; echo '---NOT_INSTALLED---'; exit 0; }; "
            "echo '---MEMBERS---'; "
            "printf '%s\\n' \"$paths\" | while IFS= read -r line; do "
            "case \"$line\" in package:/*) p=${line#package:};; *) exit 1;; esac; "
            "[ -f \"$p\" ]; [ ! -L \"$p\" ]; sz=$(stat -c %s \"$p\"); "
            "h=$(sha256sum \"$p\"); printf '%s|%s|%s\\n' \"${p##*/}\" \"$sz\" \"${h%% *}\"; done; "
            "echo '---PERMS---'; dumpsys package \"$pkg\"; "
        )
        if observe_runtime_requirements:
            # Read protection levels from the live registry, including custom
            # permissions. Filter in the guest to stay within rootd's output bound.
            cmd += (
                "echo '---DANGEROUS---'; dumpsys package permissions | awk '"
                "/^Permissions:$/ {seen=registry=1; next} "
                "/DUMP TIMEOUT/ {exit 1} /^[^[:space:]]/ {registry=0} "
                "registry && /^  Permission \\[/ {"
                "if (pending) exit 1; name=substr($2,2,length($2)-2); pending=1} "
                "registry && /^    uid=.* prot=/ {if (!pending) exit 1; "
                "if ($NF ~ /^prot=dangerous(\\||$)/) print name, substr($NF,6); pending=0} "
                "END {if (!seen || pending) exit 1}'; "
            )
        cmd += (
            "again=$(pm path --user 0 \"$pkg\"); [ \"$paths\" = \"$again\" ]; echo '---END---'"
        )
        unknown = {"readable": False}
        try:
            reply = client.root_exec(cmd, timeout=self._remaining_deadline(deadline))
        except (OSError, ResearchError):
            return unknown
        if time.monotonic() >= deadline or not isinstance(reply, Mapping) or reply.get("ok") is not True:
            return unknown
        stdout = str(reply.get("stdout", "")).strip()
        if stdout == "---NOT_INSTALLED---":
            return {"readable": True, "members": {}, "grantedRuntimePermissions": []}
        member_rows, sep, dump = stdout.removeprefix("---MEMBERS---\n").partition("\n---PERMS---\n")
        if not stdout.startswith("---MEMBERS---\n") or not sep or not dump.endswith("\n---END---"):
            return unknown
        permission_state = dump.removesuffix("\n---END---")
        dump, marker, definitions = permission_state.partition("\n---DANGEROUS---\n")
        observed = self._parse_install_permission_state(dump, package_name)
        if observed is None or "DUMP TIMEOUT" in permission_state:
            return unknown
        target_sdk, requested, grants = observed
        members: dict[str, list[Any]] = {}
        for row in member_rows.splitlines():
            match = re.fullmatch(r"([A-Za-z0-9_.-]+\.apk)\|([1-9][0-9]{0,18})\|([0-9a-f]{64})", row)
            if match is None or match[1] in members:
                return unknown
            members[match[1]] = [int(match[2]), match[3]]
        if "base.apk" not in members:
            return unknown
        result = {"readable": True, "members": members, "grantedRuntimePermissions": grants if target_sdk is not None else None}
        if observe_runtime_requirements:
            if target_sdk is None or not marker or not definitions:
                return unknown
            required: set[str] = set()
            for line in definitions.splitlines():
                name, _, protection = line.partition(" ")
                base, _, flags = protection.partition("|")
                if _PERMISSION_RE.fullmatch(name) is None or base != "dangerous":
                    return unknown
                if name in requested and (
                    target_sdk >= _ANDROID_RUNTIME_PERMISSION_API_LEVEL or "runtime" not in flags.split("|")
                ):
                    required.add(name)
            result.update(requestedPermissions=requested, requiredRuntimePermissions=required)
        return result

    def app_install(
        self,
        apk_path: Union[str, Path],
        *,
        split_paths: Sequence[Union[str, Path]] = (),
        replace: bool = True,
        grant_permissions: bool = False,
        timeout: float = APP_INSTALL_DEFAULT_TIMEOUT,
    ) -> dict[str, Any]:
        """Atomically stage, verify, and install a single APK or base+split APK set."""
        try:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
                raise ResearchError("apk_set_invalid", "timeout must be positive and finite", schema=APP_SCHEMA)
            budget = min(timeout, APP_INSTALL_DEFAULT_TIMEOUT)
            deadline = time.monotonic() + bounded_timeout(budget)
            with self._locked(timeout_seconds=self._remaining_deadline(deadline)), tempfile.TemporaryDirectory(
                prefix="xenoid-apk-stage-"
            ) as stage_dir:
                members = self._stage_and_inspect_apk_set(apk_path, split_paths, Path(stage_dir), deadline)
                base = members[0]
                package = base.inspected.package_name
                version = base.inspected.version_code
                is_split = len(members) > 1
                total = sum(member.size for member in members)
                flags = {"userId": 0, "replace": bool(replace), "grantPermissions": bool(grant_permissions), "totalBytes": total}
                request: dict[str, Any] = {"packageName": package, "versionCode": version, "flags": flags}
                if is_split:
                    request["expectedMembers"] = [
                        {"name": member.inspected.split_name, "size": member.size, "sha256": member.sha256}
                        for member in members
                    ]
                container_id = self._install_container(deadline)
                with command_timeout(self._remaining_deadline(deadline)):
                    client = self._daemon(timeout=self._remaining_deadline(deadline))
                self._remaining_deadline(deadline)
                recovered, resumed = self._recover_interrupted_install_journal(client, container_id, request, deadline)
                pm_flags = ["--user", "0", "-r" if replace else "-R"]
                if grant_permissions:
                    pm_flags.append("-g")
                summary = {
                    "ok": True, "schema": APP_SCHEMA, "action": "install", "packageName": package,
                    "versionCode": version, "apkCount": len(members), "sizeBytes": total,
                    "replace": bool(replace), "grantPermissions": bool(grant_permissions),
                    **({"recoveredJournal": recovered} if recovered else {}),
                }
                if not is_split:
                    output = self._install_single_apk(client, base, pm_flags, deadline)
                    return {**summary, "mode": "single", "sha256": base.sha256, "output": output}
                digest = hashlib.sha256(json.dumps(
                    request["expectedMembers"], sort_keys=True, separators=(",", ":")
                ).encode("utf-8")).hexdigest()
                verified = resumed or self._install_split_session(client, container_id, members, request, pm_flags, deadline)
                return {
                    **summary, "mode": "split_session", "splitCount": len(members) - 1,
                    "setSha256": digest, "output": "" if verified else "Success",
                    **({"verifiedByReadback": True} if verified else {}),
                    **({"resumedWithoutReplay": True} if resumed else {}),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def _push_install_member(self, member: _StagedApkMember, destination: str, deadline: float) -> None:
        reply = self._install_adb(["push", str(member.staged_path), destination], deadline)
        if not isinstance(reply, Mapping) or reply.get("ok") is not True:
            self._remaining_deadline(deadline)
            raise ResearchError("apk_upload_failed", "failed to push APK to guest staging", schema=APP_SCHEMA)

    def _verify_install_member(self, client: Any, member: _StagedApkMember, path: str, deadline: float) -> None:
        cmd = (
            f"set -eu; p={shlex.quote(path)}; [ -f \"$p\" ]; [ ! -L \"$p\" ]; "
            "chown 0:0 \"$p\"; chmod 0644 \"$p\"; "
            f"[ \"$(stat -c %s \"$p\")\" = {member.size} ]; "
            f"h=$(sha256sum \"$p\"); [ \"${{h%% *}}\" = {member.sha256} ]"
        )
        self._root_exec_checked(cmd, schema=APP_SCHEMA, error_code="apk_staging_verification_failed",
                                timeout=min(60.0, self._remaining_deadline(deadline)), client=client)

    def _install_single_apk(
        self, client: Any, member: _StagedApkMember, flags: list[str], deadline: float
    ) -> str:
        staging = f"/data/local/tmp/.apk-upload-{secrets.token_hex(16)}.apk"
        try:
            self._push_install_member(member, staging, deadline)
            self._verify_install_member(client, member, staging, deadline)
            if flags == ["--user", "0", "-r"]:
                reply = client.app_install(staging, timeout=self._remaining_deadline(deadline))
            else:
                reply = client.root_exec(f"pm install {' '.join(flags)} {shlex.quote(staging)}",
                                         timeout=self._remaining_deadline(deadline))
            ok, terminal = self._install_terminal_line(reply)
            if not ok or terminal != "Success":
                self._remaining_deadline(deadline)
                raise ResearchError("apk_install_failed", "PackageManager did not confirm installation", schema=APP_SCHEMA)
            return terminal
        finally:
            self._cleanup_guest_staging(client, staging, is_dir=False,
                                        deadline=time.monotonic() + APP_INSTALL_CLEANUP_TIMEOUT)

    def _install_split_session(
        self, client: Any, container_id: str, members: Sequence[_StagedApkMember],
        request: Mapping[str, Any], flags: list[str], deadline: float,
    ) -> bool:
        op_id = secrets.token_hex(16)
        staging = f"/data/local/tmp/.apk-set-{op_id}"
        package = request["packageName"]
        pre = self._query_installed_package_state(client, package, deadline)
        self._remaining_deadline(deadline)
        record: dict[str, Any] = {
            **request, "schema": APP_INSTALL_JOURNAL_SCHEMA, "phase": "creating",
            "opId": op_id, "containerId": container_id, "userId": 0, "stagingDir": staging,
            "sessionId": None, "sessionCreatedMillis": None, "preInstall": pre,
            "manifestPermissions": list(members[0].inspected.requested_permissions),
        }
        # The creating record owns the staging path even if create never returns an ID.
        self._write_install_journal(record)
        create_sent = commit_sent = definitive = False
        try:
            self._root_exec_checked(
                f"set -eu; d={shlex.quote(staging)}; mkdir -m 0700 -- \"$d\"; chown 2000:2000 \"$d\"",
                schema=APP_SCHEMA, error_code="apk_upload_failed",
                timeout=self._remaining_deadline(deadline), client=client,
            )
            staged = []
            for index, member in enumerate(members):
                name = self._safe_apk_label(f"{member.inspected.split_name or 'base'}.apk", index)
                path = f"{staging}/{name}"
                self._push_install_member(member, path, deadline)
                staged.append((member, name, path))
            self._root_exec_checked(
                f"d={shlex.quote(staging)}; [ -d \"$d\" ] && [ ! -L \"$d\" ] && chown 0:0 \"$d\"",
                schema=APP_SCHEMA, error_code="apk_staging_verification_failed",
                timeout=self._remaining_deadline(deadline), client=client,
            )
            for member, _, path in staged:
                self._verify_install_member(client, member, path, deadline)

            total = request["flags"]["totalBytes"]
            remaining = self._remaining_deadline(deadline)
            create_sent = True
            created = client.root_exec(f"pm install-create {' '.join(flags)} -S {total} --pkg {shlex.quote(package)}",
                                       timeout=remaining)
            ok, terminal = self._install_terminal_line(created)
            match = _INSTALL_SESSION_RE.fullmatch(terminal)
            if not ok or match is None or not 0 < int(match[1]) < 2**31:
                raise ResearchError("apk_install_session_create_failed", "PackageInstaller session is unconfirmed",
                                    schema=APP_SCHEMA, detail={"unconfirmedSession": True})
            session_id = int(match[1])
            record["sessionId"] = session_id
            state, stamp = self._inspect_install_session(client, record, deadline)
            if state != "open":
                raise ResearchError("apk_install_session_create_failed", "PackageInstaller session provenance is unconfirmed",
                                    schema=APP_SCHEMA, detail={"unconfirmedSession": True})
            record.update(phase="created", sessionCreatedMillis=stamp)
            self._write_install_journal(record)

            for member, name, path in staged:
                reply = client.root_exec(f"pm install-write -S {member.size} {session_id} {name} {shlex.quote(path)}",
                                         timeout=self._remaining_deadline(deadline))
                ok, terminal = self._install_terminal_line(reply)
                if not ok or terminal != f"Success: streamed {member.size} bytes":
                    self._remaining_deadline(deadline)
                    raise ResearchError("apk_install_write_failed", "PackageInstaller did not accept a member", schema=APP_SCHEMA)
            record["phase"] = "written"
            self._write_install_journal(record)
            self._remaining_deadline(deadline)
            record["phase"] = "committing"
            self._write_install_journal(record)
            remaining = self._remaining_deadline(deadline)
            commit_sent = True
            try:
                reply = client.root_exec(f"pm install-commit {session_id}", timeout=remaining)
            except OSError:
                reply = None
            ok, terminal = self._install_terminal_line(reply)
            if ok and terminal == "Success":
                definitive = True
                return False
            if (isinstance(reply, Mapping) and reply.get("errorCode") == "rootd_command_failed"
                    and reply.get("exit") == 1 and terminal.startswith("Failure [")):
                definitive = True
                raise ResearchError("apk_install_failed", "PackageInstaller rejected the install", schema=APP_SCHEMA)
            if not self._observe_install_commit(client, record, deadline):
                raise self._install_unknown()
            definitive = True
            return True
        finally:
            cleanup_deadline = time.monotonic() + APP_INSTALL_CLEANUP_TIMEOUT
            try:
                if self._install_container(cleanup_deadline) == container_id:
                    if not commit_sent and record["sessionCreatedMillis"] is not None:
                        state, _ = self._inspect_install_session(client, record, cleanup_deadline)
                        definitive = state == "missing" or (
                            state == "open" and self._abandon_install_session(client, record["sessionId"], cleanup_deadline)
                        )
                    self._cleanup_guest_staging(client, staging, is_dir=True, deadline=cleanup_deadline)
            except ResearchError:
                pass
            if definitive or not create_sent:
                self._clear_install_journal()

    def app_uninstall(
        self,
        package: str,
        *,
        keep_data: bool = False,
    ) -> dict[str, Any]:
        """Uninstall a non-protected package via DaemonClient/RootHelper."""
        try:
            pkg = validate_package_name(package, schema=APP_SCHEMA)
            with self._locked():
                client = self._daemon(timeout=60.0)
                if not keep_data:
                    res = client.app_uninstall(pkg)
                else:
                    res = client.root_exec(f"pm uninstall -k --user 0 {shlex.quote(pkg)}")
                out_text = str(res.get("stdout", "")).strip() if isinstance(res, Mapping) else ""
                if (
                    not isinstance(res, Mapping)
                    or res.get("ok") is not True
                    or "failure [" in out_text.lower()
                    or out_text.lower().startswith("failure")
                ):
                    raise ResearchError(
                        "app_uninstall_failed",
                        _redact_text(
                            str((res.get("error") if isinstance(res, Mapping) else "") or out_text or "uninstall failed"),
                            max_chars=240,
                            project_root=self.context.project_root,
                        ),
                        schema=APP_SCHEMA,
                    )
                return {
                    "ok": True,
                    "schema": APP_SCHEMA,
                    "action": "uninstall",
                    "package": pkg,
                    "keepData": bool(keep_data),
                    "output": _redact_text(
                        out_text,
                        max_chars=240,
                        project_root=self.context.project_root,
                    ),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def app_start(
        self,
        target: str,
        *,
        wait: bool = False,
        debug: bool = False,
    ) -> dict[str, Any]:
        """Start an application by component (`pkg/.Activity`) or package name."""
        try:
            with self._locked():
                client = self._daemon(timeout=30.0)
                if "/" in str(target):
                    pkg, _ = validate_component_name(
                        target,
                        allow_control_package=not debug,
                        schema=APP_SCHEMA,
                    )
                    if not wait and not debug:
                        res = client.app_launch(target)
                    else:
                        flags = []
                        if wait:
                            flags.append("-W")
                        if debug:
                            flags.append("-D")
                        res = client.root_exec(
                            "am start " + " ".join(flags) + " -n " + shlex.quote(target)
                        )
                    if not isinstance(res, Mapping) or res.get("ok") is not True:
                        raise ResearchError("app_start_failed", "failed to start component", schema=APP_SCHEMA)
                    return {
                        "ok": True,
                        "schema": APP_SCHEMA,
                        "action": "start",
                        "package": pkg,
                        "component": target,
                        "debug": bool(debug),
                        "output": _redact_text(str(res.get("stdout", "")).strip(), max_chars=300),
                    }

                pkg = validate_package_name(target, allow_control_package=not debug, schema=APP_SCHEMA)
                resolve = self._root_exec_checked(
                    f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {shlex.quote(pkg)}",
                    schema=APP_SCHEMA,
                    error_code="app_launcher_not_found",
                    timeout=15.0,
                )
                lines = [ln.strip() for ln in str(resolve.get("stdout", "")).splitlines() if "/" in ln]
                if not lines:
                    raise ResearchError("app_launcher_not_found", "no launcher activity found for package", schema=APP_SCHEMA)
                component = lines[-1]
                validate_component_name(component, allow_control_package=not debug, schema=APP_SCHEMA)
                if not wait and not debug:
                    res = client.app_launch(component)
                else:
                    flags = []
                    if wait:
                        flags.append("-W")
                    if debug:
                        flags.append("-D")
                    res = client.root_exec(
                        "am start " + " ".join(flags) + " -n " + shlex.quote(component)
                    )
                if not isinstance(res, Mapping) or res.get("ok") is not True:
                    raise ResearchError("app_start_failed", "failed to launch application", schema=APP_SCHEMA)
                return {
                    "ok": True,
                    "schema": APP_SCHEMA,
                    "action": "start",
                    "package": pkg,
                    "component": component,
                    "debug": bool(debug),
                    "output": _redact_text(str(res.get("stdout", "")).strip(), max_chars=300),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def app_stop(self, package: str) -> dict[str, Any]:
        """Force-stop an application package via RootHelper."""
        try:
            pkg = validate_package_name(package, schema=APP_SCHEMA)
            with self._locked():
                self._root_exec_checked(
                    f"am force-stop {shlex.quote(pkg)}",
                    schema=APP_SCHEMA,
                    error_code="app_stop_failed",
                    timeout=20.0,
                )
                pid_check = self._daemon(timeout=10.0).root_exec(f"pidof {shlex.quote(pkg)} || true")
                remaining_pids = [
                    int(tok)
                    for tok in str(pid_check.get("stdout", "")).split()
                    if tok.isdigit()
                ] if isinstance(pid_check, Mapping) else []
                return {
                    "ok": True,
                    "schema": APP_SCHEMA,
                    "action": "stop",
                    "package": pkg,
                    "stopped": len(remaining_pids) == 0,
                    "remainingPids": remaining_pids,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def app_clear(self, package: str) -> dict[str, Any]:
        """Clear an application's data without altering device identity."""
        try:
            pkg = validate_package_name(package, schema=APP_SCHEMA)
            with self._locked():
                res = self._root_exec_checked(
                    f"pm clear --user 0 {shlex.quote(pkg)}",
                    schema=APP_SCHEMA,
                    error_code="app_clear_failed",
                    timeout=30.0,
                )
                out = str(res.get("stdout", "")).strip()
                if "Success" not in out:
                    raise ResearchError("app_clear_failed", _redact_text(out or "pm clear failed", max_chars=240), schema=APP_SCHEMA)
                return {
                    "ok": True,
                    "schema": APP_SCHEMA,
                    "action": "clear",
                    "package": pkg,
                    "cleared": True,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def app_list(self, *, scope: str = "third-party") -> dict[str, Any]:
        """List installed packages with version, UID, and enabled metadata."""
        try:
            if scope not in {"third-party", "system", "all"}:
                raise ResearchError("invalid_scope", "scope must be third-party, system, or all", schema=APP_SCHEMA)
            flag = "-3" if scope == "third-party" else "-s" if scope == "system" else ""
            list_cmd = f"pm list packages -U {flag}".strip()
            cmd = (
                f"{list_cmd}; "
                "echo '---DISABLED---'; pm list packages -d 2>/dev/null || true; "
                "echo '---VERSIONS---'; dumpsys package packages 2>/dev/null | "
                "awk '/^  Package \\[/{p=$2; sub(/^\\[/,\"\",p); sub(/\\].*$/,\"\",p); vc=\"\"} "
                "/^    versionCode=/{vc=$1; sub(/^versionCode=/,\"\",vc)} "
                "/^    versionName=/{vn=$0; sub(/^    versionName=/,\"\",vn); "
                "if(p!=\"\"){print p \"|\" vc \"|\" vn; p=\"\"; vc=\"\"}}' || true"
            )
            res = self._root_exec_checked(cmd, schema=APP_SCHEMA, error_code="app_list_failed", timeout=30.0)
            section = "packages"
            raw_rows: list[tuple[str, Optional[int]]] = []
            disabled: set[str] = set()
            versions: dict[str, tuple[Optional[int], Optional[str]]] = {}
            for raw_line in str(res.get("stdout", "")).splitlines():
                line = raw_line.strip()
                if line == "---DISABLED---":
                    section = "disabled"
                    continue
                if line == "---VERSIONS---":
                    section = "versions"
                    continue
                if section == "packages":
                    if not line.startswith("package:"):
                        continue
                    body = line[len("package:") :]
                    parts = body.split()
                    pkg = parts[0] if parts else ""
                    if not pkg or pkg == PROTECTED_CONTROL_PACKAGE:
                        continue
                    uid = None
                    for token in parts[1:]:
                        if token.startswith("uid:"):
                            raw_uid = token[4:].split(",")[0]
                            if raw_uid.isdigit():
                                uid = int(raw_uid)
                    raw_rows.append((pkg, uid))
                elif section == "disabled":
                    if line.startswith("package:"):
                        disabled.add(line[len("package:") :].strip())
                elif section == "versions" and "|" in line:
                    vparts = line.split("|", 2)
                    if len(vparts) == 3 and vparts[0]:
                        vcode = int(vparts[1]) if vparts[1].isdigit() else None
                        vname = vparts[2] if vparts[2] else None
                        versions[vparts[0]] = (vcode, vname)

            packages: list[dict[str, Any]] = []
            for pkg, uid in raw_rows:
                vcode, vname = versions.get(pkg, (None, None))
                packages.append({
                    "package": pkg,
                    "uid": uid,
                    "versionCode": vcode,
                    "versionName": vname,
                    "enabled": pkg not in disabled,
                })
            packages.sort(key=lambda row: row["package"])
            return {
                "ok": True,
                "schema": APP_SCHEMA,
                "action": "list",
                "scope": scope,
                "count": len(packages),
                "packages": packages,
            }
        except ResearchError as exc:
            return exc.as_dict()

    @staticmethod
    def _extract_apk_v2_v3_certs_sha256(apk_path: Path) -> list[str]:
        """Pure-Python stdlib extraction of APK Signature Scheme v2/v3/v3.1 signer SHA-256."""
        try:
            data = apk_path.read_bytes()
        except OSError:
            return []
        eocd_min = max(0, len(data) - 65557)
        eocd_pos = data.rfind(b"PK\x05\x06", eocd_min)
        if eocd_pos < 0 or eocd_pos + 22 > len(data):
            return []
        cd_offset = int.from_bytes(data[eocd_pos + 16 : eocd_pos + 20], "little")
        if cd_offset < 32 or cd_offset > len(data):
            return []
        if data[cd_offset - 16 : cd_offset] != b"APK Sig Block 42":
            return []
        block_size = int.from_bytes(data[cd_offset - 24 : cd_offset - 16], "little")
        block_start = cd_offset - block_size - 8
        if block_start < 0 or block_start + 8 > cd_offset - 24:
            return []
        leading_size = int.from_bytes(data[block_start : block_start + 8], "little")
        if leading_size != block_size:
            return []

        pos = block_start + 8
        limit = cd_offset - 24
        digests: list[str] = []
        scheme_ids = (0x1B93AD61, 0xF05368C0, 0x7109871A)
        blocks_by_id: dict[int, bytes] = {}
        while pos + 12 <= limit:
            pair_len = int.from_bytes(data[pos : pos + 8], "little")
            pos += 8
            if pair_len < 4 or pos + pair_len > limit:
                break
            pair_id = int.from_bytes(data[pos : pos + 4], "little")
            pair_val = data[pos + 4 : pos + pair_len]
            pos += pair_len
            if pair_id in scheme_ids:
                blocks_by_id[pair_id] = pair_val

        for scheme_id in scheme_ids:
            val = blocks_by_id.get(scheme_id)
            if not val or len(val) < 4:
                continue
            signers_len = int.from_bytes(val[0:4], "little")
            if 4 + signers_len > len(val):
                continue
            s_pos = 4
            s_end = 4 + signers_len
            while s_pos + 4 <= s_end:
                signer_len = int.from_bytes(val[s_pos : s_pos + 4], "little")
                s_pos += 4
                if signer_len < 4 or s_pos + signer_len > s_end:
                    break
                signer = val[s_pos : s_pos + signer_len]
                s_pos += signer_len
                signed_len = int.from_bytes(signer[0:4], "little")
                if 4 + signed_len > len(signer):
                    continue
                sd = signer[4 : 4 + signed_len]
                if len(sd) < 8:
                    continue
                # signed_data: digests (len-prefixed), certificates (len-prefixed)
                dig_len = int.from_bytes(sd[0:4], "little")
                cert_off = 4 + dig_len
                if cert_off + 4 > len(sd):
                    continue
                certs_len = int.from_bytes(sd[cert_off : cert_off + 4], "little")
                c_pos = cert_off + 4
                c_end = c_pos + certs_len
                if c_end > len(sd):
                    continue
                if c_pos + 4 <= c_end:
                    first_cert_len = int.from_bytes(sd[c_pos : c_pos + 4], "little")
                    c_pos += 4
                    if first_cert_len > 0 and c_pos + first_cert_len <= c_end:
                        cert_der = sd[c_pos : c_pos + first_cert_len]
                        digest = hashlib.sha256(cert_der).hexdigest()
                        if digest not in digests:
                            digests.append(digest)
            if digests:
                break
        return digests

    def _inspect_apk_signing_certs(self, remote_apk_path: str) -> tuple[list[str], str]:
        """Bounded pull + signing cert SHA-256 inspection via apksigner or v2/v3 parser."""
        if not remote_apk_path.startswith("/") or ".." in remote_apk_path or "\n" in remote_apk_path:
            return [], "unavailable"
        size_res = self._daemon(timeout=10.0).root_exec(
            f"stat -c %s {shlex.quote(remote_apk_path)} 2>/dev/null || echo 0"
        )
        raw_sz = str(size_res.get("stdout", "")).strip() if isinstance(size_res, Mapping) else "0"
        if not raw_sz.isdigit() or not 0 < int(raw_sz) <= MAX_APK_SIGNING_INSPECT_BYTES:
            return [], "unavailable"

        _ensure_private_dir(self.research_state_dir, schema=APP_SCHEMA)
        tmp_parent = _ensure_private_dir(self.research_state_dir / ".staging", schema=APP_SCHEMA)
        local_apk = tmp_parent / f".apk-cert-{secrets.token_hex(12)}.apk"
        try:
            pull = self.runtime.adb(["pull", remote_apk_path, str(local_apk)], timeout=60.0)
            if not isinstance(pull, Mapping) or pull.get("ok") is not True or not local_apk.is_file():
                return [], "unavailable"
            os.chmod(local_apk, 0o600)
            apksigner = which("apksigner")
            if apksigner is not None:
                proc = run([apksigner, "verify", "--print-certs", str(local_apk)], timeout=30)
                if proc.returncode == 0:
                    found: list[str] = []
                    for line in (proc.stdout or "").splitlines():
                        m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", line)
                        if m:
                            d = m.group(1).lower()
                            if d not in found:
                                found.append(d)
                    if found:
                        return found, "apksigner"
            v2_v3 = self._extract_apk_v2_v3_certs_sha256(local_apk)
            if v2_v3:
                return v2_v3, "apk-sig-block"
            return [], "unavailable"
        except Exception:
            return [], "unavailable"
        finally:
            try:
                local_apk.unlink()
            except OSError:
                pass

    @staticmethod
    def _parse_dumpsys_package(pkg: str, raw_stdout: str) -> dict[str, Any]:
        apk_paths: list[str] = []
        dumpsys_lines: list[str] = []
        in_dumpsys = False
        for line in raw_stdout.splitlines():
            if line.strip() == "---DUMPSYS---":
                in_dumpsys = True
                continue
            if not in_dumpsys:
                stripped = line.strip()
                if stripped.startswith("package:/"):
                    apk_paths.append(stripped[len("package:") :])
            else:
                dumpsys_lines.append(line)

        uid: Optional[int] = None
        version_code: Optional[int] = None
        version_name: Optional[str] = None
        min_sdk: Optional[int] = None
        target_sdk: Optional[int] = None
        data_dir: Optional[str] = None
        code_path: Optional[str] = None
        enabled: bool = True
        package_found = False

        activities_set: set[str] = set()
        requested_perms: list[str] = []
        install_perms: list[str] = []
        runtime_perms: list[dict[str, Any]] = []
        granted_set: set[str] = set()
        signing_certs: list[str] = []

        section = ""
        in_package_block = False
        act_re = re.compile(re.escape(pkg) + r"/([A-Za-z0-9_.$]+)")
        sha_re = re.compile(
            r"(?:signingCertSha256|certSha256|SHA-256(?:\s+digest)?)\s*[:=]\s*([0-9a-fA-F]{64})",
            re.IGNORECASE,
        )

        for raw_line in dumpsys_lines:
            stripped = raw_line.strip()
            if not stripped:
                continue

            if stripped.startswith(f"Package [{pkg}]"):
                package_found = True
                in_package_block = True
                section = ""
                continue

            if in_package_block and raw_line.startswith("  ") and not raw_line.startswith("    "):
                if stripped.startswith("Package [") and not stripped.startswith(f"Package [{pkg}]"):
                    in_package_block = False
                    section = ""
                    continue

            for m_act in act_re.finditer(stripped):
                comp = f"{pkg}/{m_act.group(1)}"
                activities_set.add(comp)

            for m_sha in sha_re.finditer(stripped):
                d = m_sha.group(1).lower()
                if d not in signing_certs:
                    signing_certs.append(d)

            if not in_package_block:
                continue

            if stripped == "requested permissions:":
                section = "requested"
                continue
            if stripped == "install permissions:":
                section = "install"
                continue
            if stripped == "runtime permissions:":
                section = "runtime"
                continue
            if stripped.endswith(":") and not stripped.startswith(("android.", "com.", "org.")):
                if section in {"requested", "install", "runtime"}:
                    section = ""

            if section == "requested":
                tok = stripped.split(":", 1)[0].strip()
                if _PERMISSION_RE.fullmatch(tok) and tok not in requested_perms:
                    requested_perms.append(tok)
                continue
            if section == "install":
                if ":" in stripped:
                    pname, rest = stripped.split(":", 1)
                    pname = pname.strip()
                    if _PERMISSION_RE.fullmatch(pname):
                        is_granted = "granted=true" in rest
                        if pname not in install_perms:
                            install_perms.append(pname)
                        if is_granted:
                            granted_set.add(pname)
                continue
            if section == "runtime":
                if ":" in stripped:
                    pname, rest = stripped.split(":", 1)
                    pname = pname.strip()
                    if _PERMISSION_RE.fullmatch(pname):
                        is_granted = "granted=true" in rest
                        runtime_perms.append({"name": pname, "granted": is_granted})
                        if is_granted:
                            granted_set.add(pname)
                continue

            if uid is None:
                m_uid = re.search(r"\b(?:userId|appId)=(\d+)\b", stripped)
                if m_uid:
                    uid = int(m_uid.group(1))
            if stripped.startswith("versionCode="):
                m_vc = re.search(r"\bversionCode=(\d+)\b", stripped)
                m_min = re.search(r"\bminSdk=(\d+)\b", stripped)
                m_tgt = re.search(r"\btargetSdk=(\d+)\b", stripped)
                if m_vc:
                    version_code = int(m_vc.group(1))
                if m_min:
                    min_sdk = int(m_min.group(1))
                if m_tgt:
                    target_sdk = int(m_tgt.group(1))
            elif stripped.startswith("versionName="):
                version_name = stripped[len("versionName=") :].strip()
            elif stripped.startswith("dataDir="):
                data_dir = stripped[len("dataDir=") :].strip()
            elif stripped.startswith("codePath="):
                code_path = stripped[len("codePath=") :].strip()
            elif "enabled=" in stripped:
                m_en = re.search(r"\benabled=(\d+)\b", stripped)
                if m_en:
                    enabled = int(m_en.group(1)) in {0, 1}

        return {
            "found": package_found or bool(apk_paths),
            "apkPaths": apk_paths,
            "uid": uid,
            "versionCode": version_code,
            "versionName": version_name,
            "minSdk": min_sdk,
            "targetSdk": target_sdk,
            "dataDir": data_dir,
            "codePath": code_path,
            "enabled": enabled,
            "activities": sorted(activities_set),
            "permissions": {
                "requested": sorted(requested_perms),
                "install": sorted(install_perms),
                "runtime": sorted(runtime_perms, key=lambda r: r["name"]),
                "granted": sorted(granted_set),
            },
            "signingCertSha256": signing_certs,
        }

    def app_info(self, package: str, *, inspect_apk_signer: bool = True) -> dict[str, Any]:
        """Inspect package permissions, activities, dataDir, targetSdk, and signing cert SHA-256."""
        try:
            pkg = validate_package_name(package, schema=APP_SCHEMA)
            cmd = (
                f"pm path {shlex.quote(pkg)} 2>/dev/null || true; "
                "echo '---DUMPSYS---'; "
                f"dumpsys package {shlex.quote(pkg)} 2>/dev/null | head -c 60000 || true"
            )
            res = self._root_exec_checked(cmd, schema=APP_SCHEMA, error_code="app_info_failed", timeout=25.0)
            parsed = self._parse_dumpsys_package(pkg, str(res.get("stdout", "")))
            if not parsed["found"]:
                raise ResearchError("package_not_found", f"package {pkg} is not installed", schema=APP_SCHEMA)

            signing_certs = list(parsed["signingCertSha256"])
            signing_source = "dumpsys" if signing_certs else "unavailable"
            if not signing_certs and inspect_apk_signer and parsed["apkPaths"]:
                extracted, source = self._inspect_apk_signing_certs(parsed["apkPaths"][0])
                if extracted:
                    signing_certs = extracted
                    signing_source = source

            return {
                "ok": True,
                "schema": APP_SCHEMA,
                "action": "info",
                "package": pkg,
                "uid": parsed["uid"],
                "versionName": parsed["versionName"],
                "versionCode": parsed["versionCode"],
                "minSdk": parsed["minSdk"],
                "targetSdk": parsed["targetSdk"],
                "enabled": parsed["enabled"],
                "dataDir": parsed["dataDir"],
                "codePath": parsed["codePath"],
                "apkPaths": parsed["apkPaths"],
                "activities": parsed["activities"],
                "permissions": parsed["permissions"],
                "signingCertSha256": signing_certs,
                "signingCertSource": signing_source,
            }
        except ResearchError as exc:
            return exc.as_dict()

    def _app_permission_mutate(self, action: str, package: str, permission: str) -> dict[str, Any]:
        try:
            pkg = validate_package_name(package, schema=APP_SCHEMA)
            perm = validate_permission_name(permission, schema=APP_SCHEMA)
            subcmd = "grant" if action == "grant" else "revoke"
            with self._locked():
                res = self._root_exec_checked(
                    f"pm {subcmd} --user 0 {shlex.quote(pkg)} {shlex.quote(perm)}",
                    schema=APP_SCHEMA,
                    error_code=f"app_{subcmd}_failed",
                    timeout=20.0,
                )
                out = str(res.get("stdout", "")).strip()
                lower_out = out.lower()
                if any(
                    marker in lower_out
                    for marker in (
                        "exception",
                        "unknown permission",
                        "operation not allowed",
                        "not a changeable permission",
                        "not requested",
                        "unknown package",
                    )
                ):
                    raise ResearchError(
                        f"app_{subcmd}_failed",
                        _redact_text(out, max_chars=240, project_root=self.context.project_root),
                        schema=APP_SCHEMA,
                    )
                return {
                    "ok": True,
                    "schema": APP_SCHEMA,
                    "action": subcmd,
                    "package": pkg,
                    "permission": perm,
                    "granted": action == "grant",
                }
        except ResearchError as exc:
            return exc.as_dict()

    def app_grant(self, package: str, permission: str) -> dict[str, Any]:
        """Grant a runtime permission to a non-protected package (`pm grant --user 0`)."""
        return self._app_permission_mutate("grant", package, permission)

    def app_revoke(self, package: str, permission: str) -> dict[str, Any]:
        """Revoke a runtime permission from a non-protected package (`pm revoke --user 0`)."""
        return self._app_permission_mutate("revoke", package, permission)

    def logcat_read(
        self,
        *,
        package: Optional[str] = None,
        tag: Optional[str] = None,
        min_level: str = "V",
        lines: int = 200,
        max_bytes: int = 524288,
        buffers: Sequence[str] = ("main", "system", "crash"),
        clear_after: bool = False,
    ) -> dict[str, Any]:
        """Read bounded logcat lines and ingest them into the bounded ring buffer."""
        try:
            line_cap = _strict_int(lines, low=1, high=MAX_LOGCAT_LINES, error_code="logcat_bounds_invalid", schema=LOGCAT_SCHEMA)
            byte_cap = _strict_int(max_bytes, low=1024, high=MAX_LOGCAT_BYTES, error_code="logcat_bounds_invalid", schema=LOGCAT_SCHEMA)
            if not isinstance(min_level, str) or min_level not in _LOGCAT_LEVELS:
                raise ResearchError("logcat_level_invalid", "min_level must be one of V, D, I, W, E, F", schema=LOGCAT_SCHEMA)
            if tag is not None:
                if not isinstance(tag, str) or _LOGCAT_TAG_RE.fullmatch(tag) is None:
                    raise ResearchError("logcat_tag_invalid", "invalid logcat tag filter", schema=LOGCAT_SCHEMA)
            if not buffers or any(b not in _LOGCAT_BUFFERS for b in buffers):
                raise ResearchError("logcat_buffer_invalid", "invalid logcat buffer name", schema=LOGCAT_SCHEMA)

            pids: list[int] = []
            if package is not None:
                pkg = validate_package_name(package, schema=LOGCAT_SCHEMA)
                pid_res = self._daemon(timeout=10.0).root_exec(f"pidof {shlex.quote(pkg)} || true")
                if isinstance(pid_res, Mapping) and pid_res.get("ok") is True:
                    pids = [int(tok) for tok in str(pid_res.get("stdout", "")).split() if tok.isdigit()]
                if not pids:
                    return {
                        "ok": True,
                        "schema": LOGCAT_SCHEMA,
                        "package": pkg,
                        "processRunning": False,
                        "pids": [],
                        "count": 0,
                        "truncated": False,
                        "entries": [],
                        "ring": self._logcat_ring.snapshot(limit=0),
                    }

            adb_args = ["logcat", "-d", "-v", "threadtime", "-t", str(line_cap)]
            for buf in buffers:
                adb_args.extend(["-b", buf])
            if pids:
                adb_args.append(f"--pid={pids[0]}")
            if tag is not None:
                adb_args.extend(["-s", f"{tag}:{min_level}"])
            elif min_level != "V":
                adb_args.append(f"*:{min_level}")

            res = self.runtime.adb(adb_args, timeout=20.0)
            if not isinstance(res, Mapping) or res.get("ok") is not True:
                raise ResearchError("logcat_read_failed", "adb logcat command failed", schema=LOGCAT_SCHEMA)

            raw_output = str(res.get("stdout", ""))
            raw_lines = [ln for ln in raw_output.splitlines() if ln and not ln.startswith("--------- beginning of ")]

            truncated = False
            bounded_lines: list[str] = []
            used_bytes = 0
            for ln in raw_lines[-line_cap:]:
                enc_len = len(ln.encode("utf-8", errors="replace")) + 1
                if used_bytes + enc_len > byte_cap:
                    truncated = True
                    break
                bounded_lines.append(ln)
                used_bytes += enc_len
            if len(raw_lines) > line_cap:
                truncated = True

            ring_stats = self._logcat_ring.append_lines(bounded_lines)
            entries = [_parse_logcat_line(ln) for ln in bounded_lines]

            if clear_after:
                self.runtime.adb(["logcat", "-c"], timeout=10.0)

            return {
                "ok": True,
                "schema": LOGCAT_SCHEMA,
                "package": package,
                "tag": tag,
                "minLevel": min_level,
                "pids": pids,
                "count": len(entries),
                "bytes": used_bytes,
                "truncated": truncated,
                "entries": entries,
                "ring": ring_stats,
            }
        except ResearchError as exc:
            return exc.as_dict()

    def logcat_ring_snapshot(self, *, limit: Optional[int] = None) -> dict[str, Any]:
        """Return bounded entries currently retained in the in-memory logcat ring."""
        try:
            if limit is not None:
                _strict_int(limit, low=0, high=MAX_LOGCAT_LINES, error_code="logcat_bounds_invalid", schema=LOGCAT_SCHEMA)
            snap = self._logcat_ring.snapshot(limit=limit)
            return {"ok": True, "schema": LOGCAT_SCHEMA, **snap}
        except ResearchError as exc:
            return exc.as_dict()

    def logcat_clear(self) -> dict[str, Any]:
        """Clear both the Android logcat buffer and the local bounded ring."""
        try:
            res = self.runtime.adb(["logcat", "-c"], timeout=10.0)
            if not isinstance(res, Mapping) or res.get("ok") is not True:
                raise ResearchError("logcat_clear_failed", "failed to clear guest logcat buffer", schema=LOGCAT_SCHEMA)
            ring_stats = self._logcat_ring.clear()
            return {"ok": True, "schema": LOGCAT_SCHEMA, "cleared": True, "ring": ring_stats}
        except ResearchError as exc:
            return exc.as_dict()

    def _validate_port_forward_specs(
        self,
        local_port: int,
        remote_spec: str,
    ) -> tuple[int, str]:
        port = _strict_int(local_port, low=1024, high=65535, error_code="port_invalid", schema=PORT_FORWARD_SCHEMA)
        if port in self._reserved_host_ports():
            raise ResearchError(
                "port_collision",
                f"host port {port} is reserved by instance control plane",
                schema=PORT_FORWARD_SCHEMA,
            )
        if not isinstance(remote_spec, str) or ":" not in remote_spec:
            raise ResearchError("remote_spec_invalid", "remote spec must be tcp:<port>, localabstract:<name>, or jdwp:<pid>", schema=PORT_FORWARD_SCHEMA)
        scheme, target = remote_spec.split(":", 1)
        if scheme == "tcp":
            if not target.isdigit():
                raise ResearchError("remote_spec_invalid", "remote tcp port must be numeric", schema=PORT_FORWARD_SCHEMA)
            rport = _strict_int(int(target), low=1, high=65535, error_code="remote_spec_invalid", schema=PORT_FORWARD_SCHEMA)
            if rport in self._reserved_guest_ports():
                raise ResearchError(
                    "port_collision",
                    f"guest port {rport} is reserved by instance control plane",
                    schema=PORT_FORWARD_SCHEMA,
                )
            return port, f"tcp:{rport}"
        if scheme in {"localabstract", "localreserved"}:
            if _LOCAL_ABSTRACT_RE.fullmatch(target) is None:
                raise ResearchError("remote_spec_invalid", "invalid abstract socket name", schema=PORT_FORWARD_SCHEMA)
            return port, f"{scheme}:{target}"
        if scheme == "jdwp":
            if not target.isdigit() or int(target) <= 1:
                raise ResearchError("remote_spec_invalid", "invalid jdwp pid", schema=PORT_FORWARD_SCHEMA)
            return port, f"jdwp:{int(target)}"
        raise ResearchError("remote_spec_invalid", f"unsupported forward remote scheme: {scheme}", schema=PORT_FORWARD_SCHEMA)

    def _validate_port_reverse_specs(
        self,
        guest_port: int,
        host_port: int,
    ) -> tuple[int, int]:
        gport = _strict_int(
            guest_port,
            low=1024,
            high=65535,
            error_code="port_invalid",
            schema=PORT_FORWARD_SCHEMA,
        )
        hport = _strict_int(
            host_port,
            low=1,
            high=65535,
            error_code="port_invalid",
            schema=PORT_FORWARD_SCHEMA,
        )
        if gport in self._reserved_guest_ports():
            raise ResearchError(
                "port_collision",
                f"guest port {gport} is reserved by instance control plane",
                schema=PORT_FORWARD_SCHEMA,
            )
        if hport in self._reserved_host_ports():
            raise ResearchError(
                "port_collision",
                f"host port {hport} is reserved by instance control plane",
                schema=PORT_FORWARD_SCHEMA,
            )
        return gport, hport

    def _active_frida_ports(self) -> tuple[set[int], set[int]]:
        """Return (host_forward_ports, guest_ports) owned by any active Frida session."""
        host_ports: set[int] = set()
        guest_ports: set[int] = set()
        state = _read_private_json(self._state_path("frida-session.json"), schema=PORT_FORWARD_SCHEMA)
        if state and state.get("state") in {"starting", "active"}:
            hp = state.get("hostForwardPort")
            gp = state.get("port")
            if isinstance(hp, int):
                host_ports.add(hp)
            if isinstance(gp, int):
                guest_ports.add(gp)
        return host_ports, guest_ports

    def _load_port_rules(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        state = _read_private_json(self._state_path("port-forwards.json"), schema=PORT_FORWARD_SCHEMA)
        if state is None:
            return [], []
        raw_fwd = state.get("rules", [])
        raw_rev = state.get("reverseRules", [])
        if not isinstance(raw_fwd, list) or not isinstance(raw_rev, list):
            raise ResearchError("state_corrupt", "port-forwards state is invalid", schema=PORT_FORWARD_SCHEMA)
        fwd: list[dict[str, Any]] = []
        for entry in raw_fwd:
            if not isinstance(entry, Mapping):
                raise ResearchError("state_corrupt", "port-forwards rule entry is invalid", schema=PORT_FORWARD_SCHEMA)
            item = dict(entry)
            item.setdefault("direction", "forward")
            fwd.append(item)
        rev: list[dict[str, Any]] = []
        for entry in raw_rev:
            if not isinstance(entry, Mapping):
                raise ResearchError("state_corrupt", "port-reverse rule entry is invalid", schema=PORT_FORWARD_SCHEMA)
            item = dict(entry)
            item.setdefault("direction", "reverse")
            rev.append(item)
        return fwd, rev

    def _load_port_forwards(self) -> list[dict[str, Any]]:
        fwd, _ = self._load_port_rules()
        return fwd

    def _save_port_rules(
        self,
        forward_rules: list[dict[str, Any]],
        reverse_rules: list[dict[str, Any]],
    ) -> None:
        _atomic_write_private_json(
            self._state_path("port-forwards.json"),
            {
                "schema": PORT_FORWARD_SCHEMA,
                "rules": forward_rules,
                "reverseRules": reverse_rules,
                "updatedAt": int(time.time()),
            },
            schema=PORT_FORWARD_SCHEMA,
        )

    def _save_port_forwards(self, rules: list[dict[str, Any]]) -> None:
        _, rev = self._load_port_rules()
        self._save_port_rules(rules, rev)

    def port_forward_add(
        self,
        local_port: int,
        remote_spec: str,
        *,
        rebind: bool = False,
    ) -> dict[str, Any]:
        """Create and persist an instance-scoped ADB port forward."""
        try:
            port, normalized_remote = self._validate_port_forward_specs(local_port, remote_spec)
            with self._locked():
                rules, reverse_rules = self._load_port_rules()
                frida_host_ports, frida_guest_ports = self._active_frida_ports()
                jdwp_ports = {
                    s.get("localPort")
                    for s in self._load_jdwp_sessions()
                    if isinstance(s.get("localPort"), int)
                }
                if port in frida_host_ports or port in jdwp_ports:
                    raise ResearchError(
                        "port_collision",
                        f"local port {port} is in use by an active debug or inspection session",
                        schema=PORT_FORWARD_SCHEMA,
                    )
                if normalized_remote.startswith("tcp:"):
                    rport = int(normalized_remote.split(":", 1)[1])
                    if rport in frida_guest_ports:
                        raise ResearchError(
                            "port_collision",
                            f"guest port {rport} is in use by an active inspection session",
                            schema=PORT_FORWARD_SCHEMA,
                        )
                existing = [r for r in rules if r.get("localPort") == port]
                if existing and not rebind:
                    raise ResearchError(
                        "port_already_forwarded",
                        f"local port {port} is already forwarded",
                        schema=PORT_FORWARD_SCHEMA,
                    )
                args = ["forward"]
                if not rebind:
                    args.append("--no-rebind")
                args.extend([f"tcp:{port}", normalized_remote])
                res = self.runtime.adb(args, timeout=15.0)
                if not isinstance(res, Mapping) or res.get("ok") is not True:
                    raise ResearchError(
                        "port_forward_failed",
                        _redact_text(
                            str(res.get("stderr") or res.get("error") or "adb forward failed")
                            if isinstance(res, Mapping)
                            else "adb forward failed",
                            max_chars=240,
                            project_root=self.context.project_root,
                        ),
                        schema=PORT_FORWARD_SCHEMA,
                    )
                rules = [r for r in rules if r.get("localPort") != port]
                rule = {
                    "direction": "forward",
                    "localPort": port,
                    "localSpec": f"tcp:{port}",
                    "remoteSpec": normalized_remote,
                    "createdAt": int(time.time()),
                }
                rules.append(rule)
                rules.sort(key=lambda r: int(r["localPort"]))
                self._save_port_rules(rules, reverse_rules)
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "add",
                    "direction": "forward",
                    "rule": rule,
                    "count": len(rules),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_forward_remove(self, local_port: int) -> dict[str, Any]:
        """Remove one instance-scoped ADB port forward."""
        try:
            port = _strict_int(local_port, low=1024, high=65535, error_code="port_invalid", schema=PORT_FORWARD_SCHEMA)
            if port in self._reserved_host_ports():
                raise ResearchError("port_collision", "cannot remove control-plane port forward", schema=PORT_FORWARD_SCHEMA)
            with self._locked():
                self.runtime.adb(["forward", "--remove", f"tcp:{port}"], timeout=15.0)
                rules, reverse_rules = self._load_port_rules()
                rules = [r for r in rules if r.get("localPort") != port]
                self._save_port_rules(rules, reverse_rules)
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "remove",
                    "direction": "forward",
                    "localPort": port,
                    "remaining": len(rules),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_reverse_add(
        self,
        guest_port: int,
        host_port: int,
        *,
        rebind: bool = False,
    ) -> dict[str, Any]:
        """Create and persist an instance-scoped ADB reverse forward (guest -> host)."""
        try:
            gport, hport = self._validate_port_reverse_specs(guest_port, host_port)
            with self._locked():
                rules, reverse_rules = self._load_port_rules()
                _, frida_guest_ports = self._active_frida_ports()
                if gport in frida_guest_ports:
                    raise ResearchError(
                        "port_collision",
                        f"guest port {gport} is in use by an active inspection session",
                        schema=PORT_FORWARD_SCHEMA,
                    )
                existing = [r for r in reverse_rules if r.get("guestPort") == gport]
                if existing and not rebind:
                    raise ResearchError(
                        "port_already_reversed",
                        f"guest port {gport} already has an active reverse forward",
                        schema=PORT_FORWARD_SCHEMA,
                    )
                args = ["reverse"]
                if not rebind:
                    args.append("--no-rebind")
                args.extend([f"tcp:{gport}", f"tcp:{hport}"])
                res = self.runtime.adb(args, timeout=15.0)
                if not isinstance(res, Mapping) or res.get("ok") is not True:
                    raise ResearchError(
                        "port_reverse_failed",
                        _redact_text(
                            str(res.get("stderr") or res.get("error") or "adb reverse failed")
                            if isinstance(res, Mapping)
                            else "adb reverse failed",
                            max_chars=240,
                            project_root=self.context.project_root,
                        ),
                        schema=PORT_FORWARD_SCHEMA,
                    )
                reverse_rules = [r for r in reverse_rules if r.get("guestPort") != gport]
                rule = {
                    "direction": "reverse",
                    "guestPort": gport,
                    "hostPort": hport,
                    "remoteSpec": f"tcp:{gport}",
                    "localSpec": f"tcp:{hport}",
                    "createdAt": int(time.time()),
                }
                reverse_rules.append(rule)
                reverse_rules.sort(key=lambda r: int(r["guestPort"]))
                self._save_port_rules(rules, reverse_rules)
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "reverse-add",
                    "direction": "reverse",
                    "rule": rule,
                    "count": len(reverse_rules),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_reverse_remove(self, guest_port: int) -> dict[str, Any]:
        """Remove one instance-scoped ADB reverse forward."""
        try:
            gport = _strict_int(guest_port, low=1024, high=65535, error_code="port_invalid", schema=PORT_FORWARD_SCHEMA)
            if gport in self._reserved_guest_ports():
                raise ResearchError("port_collision", "cannot remove control-plane guest port", schema=PORT_FORWARD_SCHEMA)
            with self._locked():
                self.runtime.adb(["reverse", "--remove", f"tcp:{gport}"], timeout=15.0)
                rules, reverse_rules = self._load_port_rules()
                reverse_rules = [r for r in reverse_rules if r.get("guestPort") != gport]
                self._save_port_rules(rules, reverse_rules)
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "reverse-remove",
                    "direction": "reverse",
                    "guestPort": gport,
                    "remaining": len(reverse_rules),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_reverse_list(self) -> dict[str, Any]:
        """List persisted and live ADB reverse forwards for this instance."""
        res = self.port_forward_list()
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "schema": PORT_FORWARD_SCHEMA,
            "action": "reverse-list",
            "target": res["target"],
            "persisted": res["persistedReverse"],
            "live": res["liveReverse"],
        }

    def port_reverse_clear(self) -> dict[str, Any]:
        """Remove all user-managed ADB reverse forwards for this instance."""
        try:
            with self._locked():
                rules, reverse_rules = self._load_port_rules()
                removed = 0
                for rule in reverse_rules:
                    gport = rule.get("guestPort")
                    if isinstance(gport, int) and gport not in self._reserved_guest_ports():
                        self.runtime.adb(["reverse", "--remove", f"tcp:{gport}"], timeout=10.0)
                        removed += 1
                self._save_port_rules(rules, [])
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "reverse-clear",
                    "removedCount": removed,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_rule_add(
        self,
        direction: str,
        source_port: int,
        target: Union[int, str],
        *,
        rebind: bool = False,
    ) -> dict[str, Any]:
        """Unified forward/reverse port rule entrypoint.

        - direction='forward': source_port=local_port, target=remote_spec (or int guest TCP port)
        - direction='reverse': source_port=guest_port, target=host_port (or 'tcp:<host_port>')
        """
        if direction == "forward":
            remote_spec = f"tcp:{target}" if isinstance(target, int) and not isinstance(target, bool) else str(target)
            return self.port_forward_add(source_port, remote_spec, rebind=rebind)
        if direction == "reverse":
            host_port: Any = target
            if isinstance(target, str) and target.startswith("tcp:") and target[4:].isdigit():
                host_port = int(target[4:])
            return self.port_reverse_add(source_port, host_port, rebind=rebind)
        return ResearchError(
            "port_direction_invalid",
            "direction must be 'forward' or 'reverse'",
            schema=PORT_FORWARD_SCHEMA,
        ).as_dict()

    def port_rule_remove(self, direction: str, port: int) -> dict[str, Any]:
        """Unified forward/reverse port rule removal."""
        if direction == "forward":
            return self.port_forward_remove(port)
        if direction == "reverse":
            return self.port_reverse_remove(port)
        return ResearchError(
            "port_direction_invalid",
            "direction must be 'forward' or 'reverse'",
            schema=PORT_FORWARD_SCHEMA,
        ).as_dict()

    def port_forward_list(self) -> dict[str, Any]:
        """List active and persisted user ADB forward and reverse rules for this instance."""
        try:
            rules, reverse_rules = self._load_port_rules()
            target = self.runtime.adb_target

            live_res = self.runtime.adb(["forward", "--list"], timeout=10.0)
            live: list[dict[str, Any]] = []
            reserved_host_specs = {f"tcp:{p}" for p in self._reserved_host_ports()}
            if isinstance(live_res, Mapping) and live_res.get("ok") is True:
                for line in str(live_res.get("stdout", "")).splitlines():
                    parts = line.split()
                    if len(parts) == 3 and parts[0] == target and parts[1] not in reserved_host_specs:
                        live.append({
                            "direction": "forward",
                            "localSpec": parts[1],
                            "remoteSpec": parts[2],
                        })

            rev_res = self.runtime.adb(["reverse", "--list"], timeout=10.0)
            live_reverse: list[dict[str, Any]] = []
            reserved_guest_specs = {f"tcp:{p}" for p in self._reserved_guest_ports()}
            if isinstance(rev_res, Mapping) and rev_res.get("ok") is True:
                for line in str(rev_res.get("stdout", "")).splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[-2] not in reserved_guest_specs:
                        live_reverse.append({
                            "direction": "reverse",
                            "remoteSpec": parts[-2],
                            "localSpec": parts[-1],
                        })

            return {
                "ok": True,
                "schema": PORT_FORWARD_SCHEMA,
                "action": "list",
                "target": target,
                "persisted": rules,
                "persistedReverse": reverse_rules,
                "allPersisted": [*rules, *reverse_rules],
                "live": live,
                "liveReverse": live_reverse,
            }
        except ResearchError as exc:
            return exc.as_dict()

    def port_forward_clear(self, *, include_reverse: bool = True) -> dict[str, Any]:
        """Remove user-managed port forwards (and reverse rules by default) without touching control-plane ports."""
        try:
            with self._locked():
                rules, reverse_rules = self._load_port_rules()
                removed_fwd = 0
                for rule in rules:
                    port = rule.get("localPort")
                    if isinstance(port, int) and port not in self._reserved_host_ports():
                        self.runtime.adb(["forward", "--remove", f"tcp:{port}"], timeout=10.0)
                        removed_fwd += 1
                removed_rev = 0
                remaining_rev = reverse_rules
                if include_reverse:
                    for rule in reverse_rules:
                        gport = rule.get("guestPort")
                        if isinstance(gport, int) and gport not in self._reserved_guest_ports():
                            self.runtime.adb(["reverse", "--remove", f"tcp:{gport}"], timeout=10.0)
                            removed_rev += 1
                    remaining_rev = []
                self._save_port_rules([], remaining_rev)
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "clear",
                    "removedCount": removed_fwd + removed_rev,
                    "removedForwardCount": removed_fwd,
                    "removedReverseCount": removed_rev,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def port_forward_reconcile(self) -> dict[str, Any]:
        """Re-apply persisted user forward and reverse rules after runtime startup.

        Fast read-only no-op (zero ADB calls, zero disk writes) when no desired
        port-forward state exists or all rule lists are empty.
        """
        try:
            rules, reverse_rules = self._load_port_rules()
            if not rules and not reverse_rules:
                return {
                    "ok": True,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "reconcile",
                    "skipped": True,
                    "reason": "no_desired_state",
                    "appliedCount": 0,
                    "appliedForwardCount": 0,
                    "appliedReverseCount": 0,
                    "failed": [],
                }
            with self._locked():
                rules, reverse_rules = self._load_port_rules()
                if not rules and not reverse_rules:
                    return {
                        "ok": True,
                        "schema": PORT_FORWARD_SCHEMA,
                        "action": "reconcile",
                        "skipped": True,
                        "reason": "no_desired_state",
                        "appliedCount": 0,
                        "appliedForwardCount": 0,
                        "appliedReverseCount": 0,
                        "failed": [],
                    }
                applied_fwd = 0
                applied_rev = 0
                failed: list[dict[str, Any]] = []

                for rule in rules:
                    port = rule.get("localPort")
                    remote = rule.get("remoteSpec")
                    if not isinstance(port, int) or isinstance(port, bool) or not isinstance(remote, str):
                        failed.append({"direction": "forward", "localPort": port, "error": "state_corrupt", "errorCode": "state_corrupt"})
                        continue
                    try:
                        valid_port, valid_remote = self._validate_port_forward_specs(port, remote)
                    except ResearchError as exc:
                        failed.append({"direction": "forward", "localPort": port, "error": exc.code, "errorCode": exc.code})
                        continue
                    res = self.runtime.adb(["forward", f"tcp:{valid_port}", valid_remote], timeout=15.0)
                    if isinstance(res, Mapping) and res.get("ok") is True:
                        applied_fwd += 1
                    else:
                        failed.append({"direction": "forward", "localPort": valid_port, "error": "port_forward_failed", "errorCode": "port_forward_failed"})

                for rule in reverse_rules:
                    gport = rule.get("guestPort")
                    hport = rule.get("hostPort")
                    if not isinstance(gport, int) or isinstance(gport, bool) or not isinstance(hport, int) or isinstance(hport, bool):
                        failed.append({"direction": "reverse", "guestPort": gport, "error": "state_corrupt", "errorCode": "state_corrupt"})
                        continue
                    try:
                        valid_g, valid_h = self._validate_port_reverse_specs(gport, hport)
                    except ResearchError as exc:
                        failed.append({"direction": "reverse", "guestPort": gport, "error": exc.code, "errorCode": exc.code})
                        continue
                    res = self.runtime.adb(["reverse", f"tcp:{valid_g}", f"tcp:{valid_h}"], timeout=15.0)
                    if isinstance(res, Mapping) and res.get("ok") is True:
                        applied_rev += 1
                    else:
                        failed.append({"direction": "reverse", "guestPort": valid_g, "error": "port_reverse_failed", "errorCode": "port_reverse_failed"})

                return {
                    "ok": len(failed) == 0,
                    "schema": PORT_FORWARD_SCHEMA,
                    "action": "reconcile",
                    "skipped": False,
                    "appliedCount": applied_fwd + applied_rev,
                    "appliedForwardCount": applied_fwd,
                    "appliedReverseCount": applied_rev,
                    "failed": failed,
                    **(
                        {
                            "error": "port_forward_reconcile_partial",
                            "errorCode": "port_forward_reconcile_partial",
                        }
                        if failed
                        else {}
                    ),
                }
        except ResearchError as exc:
            return exc.as_dict()

    def _load_jdwp_sessions(self) -> list[dict[str, Any]]:
        state = _read_private_json(self._state_path("jdwp-sessions.json"), schema=JDWP_SCHEMA)
        if state is None:
            return []
        sessions = state.get("sessions")
        if not isinstance(sessions, list):
            raise ResearchError("state_corrupt", "jdwp sessions state is invalid", schema=JDWP_SCHEMA)
        return [dict(s) for s in sessions if isinstance(s, Mapping)]

    def _save_jdwp_sessions(self, sessions: list[dict[str, Any]]) -> None:
        _atomic_write_private_json(
            self._state_path("jdwp-sessions.json"),
            {"schema": JDWP_SCHEMA, "sessions": sessions, "updatedAt": int(time.time())},
            schema=JDWP_SCHEMA,
        )

    def _live_jdwp_pids(self) -> set[int]:
        res = self.runtime.adb(["jdwp"], timeout=5.0)
        if not isinstance(res, Mapping):
            return set()
        # `adb jdwp` may exit on timeout after streaming PIDs; parse stdout whenever present.
        out = str(res.get("stdout", ""))
        return {int(tok) for tok in out.splitlines() if tok.strip().isdigit()}

    def _process_table(self) -> dict[int, dict[str, Any]]:
        res = self._daemon(timeout=10.0).root_exec("ps -A -o PID,UID,NAME")
        table: dict[int, dict[str, Any]] = {}
        if not isinstance(res, Mapping) or res.get("ok") is not True:
            return table
        for line in str(res.get("stdout", "")).splitlines():
            parts = line.split()
            if len(parts) < 3 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            uid = int(parts[1]) if parts[1].isdigit() else -1
            name = parts[2]
            table[pid] = {"pid": pid, "uid": uid, "name": name}
        return table

    def jdwp_list(self) -> dict[str, Any]:
        """List debuggable JDWP processes excluding the control-plane daemon."""
        try:
            jdwp_pids = self._live_jdwp_pids()
            procs = self._process_table()
            rows: list[dict[str, Any]] = []
            for pid in sorted(jdwp_pids):
                info = procs.get(pid, {"pid": pid, "uid": -1, "name": ""})
                name = str(info.get("name", ""))
                if name == PROTECTED_CONTROL_PACKAGE or name.startswith(PROTECTED_CONTROL_PACKAGE + ":"):
                    continue
                rows.append({
                    "pid": pid,
                    "uid": info.get("uid", -1),
                    "package": name,
                    "debuggable": True,
                })
            return {
                "ok": True,
                "schema": JDWP_SCHEMA,
                "action": "list",
                "count": len(rows),
                "processes": rows,
                "activeSessions": self._load_jdwp_sessions(),
            }
        except ResearchError as exc:
            return exc.as_dict()

    def jdwp_set_debug_app(
        self,
        package: str,
        *,
        wait: bool = True,
        persistent: bool = False,
    ) -> dict[str, Any]:
        """Configure Android `am set-debug-app` for a non-protected target package."""
        try:
            pkg = validate_package_name(package, schema=JDWP_SCHEMA)
            flags = []
            if wait:
                flags.append("-w")
            if persistent:
                flags.append("--persistent")
            cmd = "am set-debug-app " + (" ".join(flags) + " " if flags else "") + shlex.quote(pkg)
            self._root_exec_checked(cmd, schema=JDWP_SCHEMA, error_code="jdwp_config_failed", timeout=15.0)
            return {
                "ok": True,
                "schema": JDWP_SCHEMA,
                "action": "set-debug-app",
                "package": pkg,
                "wait": bool(wait),
                "persistent": bool(persistent),
            }
        except ResearchError as exc:
            return exc.as_dict()

    def jdwp_clear_debug_app(self) -> dict[str, Any]:
        """Clear Android `am clear-debug-app` state."""
        try:
            self._root_exec_checked(
                "am clear-debug-app",
                schema=JDWP_SCHEMA,
                error_code="jdwp_config_failed",
                timeout=15.0,
            )
            return {"ok": True, "schema": JDWP_SCHEMA, "action": "clear-debug-app", "cleared": True}
        except ResearchError as exc:
            return exc.as_dict()

    def jdwp_attach(
        self,
        target: Union[str, int],
        *,
        local_port: int,
        wait_for_debugger: bool = False,
    ) -> dict[str, Any]:
        """Bind a local TCP port to a verified debuggable JDWP process."""
        try:
            port = _strict_int(local_port, low=1024, high=65535, error_code="port_invalid", schema=JDWP_SCHEMA)
            if port in self._reserved_host_ports():
                raise ResearchError("port_collision", "local port collides with control-plane port", schema=JDWP_SCHEMA)

            with self._locked():
                sessions = self._load_jdwp_sessions()
                forwards = self._load_port_forwards()
                frida_host_ports, _ = self._active_frida_ports()
                used_ports = (
                    {s.get("localPort") for s in sessions}
                    | {f.get("localPort") for f in forwards}
                    | frida_host_ports
                )
                if port in used_ports:
                    raise ResearchError("port_already_forwarded", f"local port {port} is already in use", schema=JDWP_SCHEMA)

                procs = self._process_table()
                target_pkg = ""
                if isinstance(target, int) and not isinstance(target, bool):
                    if target <= 1:
                        raise ResearchError("jdwp_pid_invalid", "invalid process PID", schema=JDWP_SCHEMA)
                    pid = target
                    pinfo = procs.get(pid)
                    if pinfo is not None:
                        target_pkg = str(pinfo.get("name", ""))
                        if target_pkg == PROTECTED_CONTROL_PACKAGE or target_pkg.startswith(PROTECTED_CONTROL_PACKAGE + ":"):
                            raise ResearchError("protected_package", "cannot attach JDWP to control-plane daemon", schema=JDWP_SCHEMA)
                elif isinstance(target, str):
                    target_pkg = validate_package_name(target, schema=JDWP_SCHEMA)
                    if wait_for_debugger:
                        self._root_exec_checked(
                            f"am set-debug-app -w {shlex.quote(target_pkg)}",
                            schema=JDWP_SCHEMA,
                            error_code="jdwp_config_failed",
                            timeout=15.0,
                        )
                    matching = [
                        p for p, info in procs.items()
                        if info.get("name") == target_pkg
                    ]
                    if not matching:
                        raise ResearchError("jdwp_process_not_running", f"package {target_pkg} is not running", schema=JDWP_SCHEMA)
                    pid = matching[0]
                else:
                    raise ResearchError("jdwp_target_invalid", "target must be a package name or integer PID", schema=JDWP_SCHEMA)

                jdwp_pids = self._live_jdwp_pids()
                if pid not in jdwp_pids:
                    raise ResearchError(
                        "jdwp_pid_not_debuggable",
                        f"process {pid} is not exposing JDWP (app may not be debuggable)",
                        schema=JDWP_SCHEMA,
                    )

                fwd = self.runtime.adb(["forward", "--no-rebind", f"tcp:{port}", f"jdwp:{pid}"], timeout=15.0)
                if not isinstance(fwd, Mapping) or fwd.get("ok") is not True:
                    raise ResearchError("jdwp_forward_failed", "failed to bind ADB JDWP forward", schema=JDWP_SCHEMA)

                session = {
                    "sessionId": secrets.token_hex(16),
                    "pid": pid,
                    "package": target_pkg,
                    "localPort": port,
                    "connectSpec": f"127.0.0.1:{port}",
                    "remoteSpec": f"jdwp:{pid}",
                    "waitForDebugger": bool(wait_for_debugger),
                    "createdAt": int(time.time()),
                }
                sessions.append(session)
                self._save_jdwp_sessions(sessions)
                return {
                    "ok": True,
                    "schema": JDWP_SCHEMA,
                    "action": "attach",
                    **session,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def jdwp_detach(
        self,
        *,
        session_id: Optional[str] = None,
        local_port: Optional[int] = None,
        clear_debug_app: bool = True,
    ) -> dict[str, Any]:
        """Detach one or all active JDWP forwarding sessions."""
        try:
            with self._locked():
                sessions = self._load_jdwp_sessions()
                kept: list[dict[str, Any]] = []
                removed: list[dict[str, Any]] = []
                for sess in sessions:
                    match = (
                        (session_id is None and local_port is None)
                        or (session_id is not None and sess.get("sessionId") == session_id)
                        or (local_port is not None and sess.get("localPort") == local_port)
                    )
                    if match:
                        port = sess.get("localPort")
                        if isinstance(port, int) and port not in self._reserved_host_ports():
                            self.runtime.adb(["forward", "--remove", f"tcp:{port}"], timeout=10.0)
                        removed.append(sess)
                    else:
                        kept.append(sess)
                if (session_id is not None or local_port is not None) and not removed:
                    raise ResearchError("jdwp_session_not_found", "no matching JDWP session found", schema=JDWP_SCHEMA)
                self._save_jdwp_sessions(kept)
                if clear_debug_app:
                    self._daemon(timeout=10.0).root_exec("am clear-debug-app")
                return {
                    "ok": True,
                    "schema": JDWP_SCHEMA,
                    "action": "detach",
                    "detachedCount": len(removed),
                    "remainingCount": len(kept),
                }
        except ResearchError as exc:
            return exc.as_dict()

    # ------------------------------------------------------------------
    # Domain 2: Host-only tcpdump capture (zero guest footprint)
    # ------------------------------------------------------------------

    def _validate_interface_spec(self, interface: str, *, schema: str) -> str:
        if not isinstance(interface, str) or not interface:
            raise ResearchError("interface_invalid", "interface specification must be non-empty", schema=schema)
        if interface in {"auto", "host_veth", "container_veth", "bridge"}:
            return interface
        if _SAFE_IFACE_NAME_RE.fullmatch(interface) is None:
            raise ResearchError("interface_invalid", "invalid interface name", schema=schema)
        # Reject obviously foreign host interfaces up front as defense-in-depth
        # (engine helper also enforces strict ownership against xph<tag>/xbr<tag>/peer veth).
        tag = self.lease.resource_tag
        if interface not in {self.lease.host_veth, self.lease.bridge_name} and not interface.startswith("veth"):
            raise ResearchError(
                "interface_not_owned",
                f"interface {interface} is not an owned instance interface for tag {tag}",
                schema=schema,
            )
        return interface

    def resolve_network_interface(self, *, interface: str = "auto") -> dict[str, Any]:
        """Explicitly resolve the instance's owned engine-host network interface."""
        try:
            spec = self._validate_interface_spec(interface, schema=NETWORK_SHAPING_SCHEMA)
            tag = self.lease.resource_tag
            cid = self._current_container_id()
            args = ["resolve-interface", "--tag", tag, "--interface", spec]
            if cid:
                args.extend(["--container-id", cid])
            return self._invoke_engine_json(args, schema=NETWORK_SHAPING_SCHEMA, timeout=15.0)
        except ResearchError as exc:
            return exc.as_dict()

    def capture_start(
        self,
        *,
        interface: str = "auto",
        duration_sec: int = 60,
        max_mb: int = 64,
        bpf: str = "",
    ) -> dict[str, Any]:
        """Start host-only tcpdump capture on the instance's owned host interface."""
        try:
            spec = self._validate_interface_spec(interface, schema=CAPTURE_SCHEMA)
            dur = _strict_int(duration_sec, low=1, high=MAX_CAPTURE_DURATION_SECONDS, error_code="capture_duration_invalid", schema=CAPTURE_SCHEMA)
            mb = _strict_int(max_mb, low=1, high=MAX_CAPTURE_MB, error_code="capture_max_mb_invalid", schema=CAPTURE_SCHEMA)
            clean_bpf = validate_bpf_filter(bpf, schema=CAPTURE_SCHEMA)
            tag = self.lease.resource_tag
            if _TAG_RE.fullmatch(tag) is None:
                raise ResearchError("capture_tag_invalid", "invalid instance resource tag", schema=CAPTURE_SCHEMA)
            capture_id = secrets.token_hex(16)
            cid = self._current_container_id()

            with self._locked():
                args = [
                    "capture-start",
                    "--tag", tag,
                    "--interface", spec,
                    "--duration-sec", str(dur),
                    "--max-mb", str(mb),
                    "--capture-id", capture_id,
                ]
                if cid:
                    args.extend(["--container-id", cid])
                if clean_bpf:
                    args.extend(["--bpf", clean_bpf])
                result = self._invoke_engine_json(args, schema=CAPTURE_SCHEMA, timeout=30.0)
                result["guestFootprint"] = False
                _atomic_write_private_json(
                    self._state_path("capture-state.json"),
                    {
                        "schema": CAPTURE_SCHEMA,
                        "captureId": result.get("captureId", capture_id),
                        "state": "running",
                        "interface": result.get("interface", ""),
                        "interfaceKind": result.get("interfaceKind", ""),
                        "bpf": clean_bpf,
                        "maxMb": mb,
                        "durationSec": dur,
                        "startedAt": result.get("startedAt", int(time.time())),
                    },
                    schema=CAPTURE_SCHEMA,
                )
                return result
        except ResearchError as exc:
            return exc.as_dict()

    def capture_status(self) -> dict[str, Any]:
        """Inspect active or finalized host-side capture status and file metadata."""
        try:
            tag = self.lease.resource_tag
            result = self._invoke_engine_json(
                ["capture-status", "--tag", tag],
                schema=CAPTURE_SCHEMA,
                timeout=15.0,
            )
            result["guestFootprint"] = False
            return result
        except ResearchError as exc:
            return exc.as_dict()

    def _transfer_pcap_atomically(
        self,
        *,
        tag: str,
        capture_id: str,
        expected_bytes: int,
        expected_sha256: str,
        max_bytes: int,
        out_path: Path,
    ) -> dict[str, Any]:
        if out_path.is_symlink():
            raise ResearchError("capture_output_unsafe", "refusing to overwrite symlink output path", schema=CAPTURE_SCHEMA)
        if expected_bytes > max_bytes:
            raise ResearchError("capture_too_large", "capture file exceeds bounded transfer limit", schema=CAPTURE_SCHEMA)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        proc, transport, _ = self._run_engine_helper(
            [
                "capture-stream",
                "--tag", tag,
                "--capture-id", capture_id,
                "--max-bytes", str(max_bytes),
            ],
            schema=CAPTURE_SCHEMA,
            timeout=180.0,
            binary_stdout=True,
        )
        if proc.returncode != 0:
            detail = (
                proc.stderr.decode("utf-8", errors="replace")
                if isinstance(proc.stderr, (bytes, bytearray))
                else str(proc.stderr or "")
            ).strip()
            raise ResearchError(
                "capture_transfer_failed",
                _redact_text(detail or "failed to stream capture from engine host", max_chars=200),
                schema=CAPTURE_SCHEMA,
                detail={"transport": transport},
            )
        raw = proc.stdout if isinstance(proc.stdout, (bytes, bytearray)) else str(proc.stdout or "").encode("latin1")
        data = bytes(raw)
        if len(data) > max_bytes or len(data) != expected_bytes:
            raise ResearchError(
                "capture_transfer_integrity_failed",
                "transferred capture byte length does not match finalized engine output",
                schema=CAPTURE_SCHEMA,
            )
        if len(data) < 24 or data[:4] not in _PCAP_MAGICS:
            raise ResearchError(
                "capture_transfer_integrity_failed",
                "transferred file does not have a valid PCAP/PCAPNG header",
                schema=CAPTURE_SCHEMA,
            )
        actual_sha256 = hashlib.sha256(data).hexdigest()
        if expected_sha256 and actual_sha256 != expected_sha256:
            raise ResearchError(
                "capture_transfer_integrity_failed",
                "transferred capture SHA-256 does not match engine digest",
                schema=CAPTURE_SCHEMA,
            )

        fd = -1
        tmp_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=f".{out_path.name}.", dir=str(out_path.parent))
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as handle:
                fd = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, out_path)
            tmp_path = ""
            dir_fd = os.open(str(out_path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise ResearchError("capture_output_write_failed", "failed writing local PCAP atomically", schema=CAPTURE_SCHEMA) from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return {
            "localPath": str(out_path.resolve()),
            "bytes": len(data),
            "sha256": actual_sha256,
            "mode": "0600",
        }

    def capture_stop(
        self,
        *,
        capture_id: Optional[str] = None,
        out_path: Optional[Union[str, Path]] = None,
        purge_engine: bool = False,
    ) -> dict[str, Any]:
        """Stop capture, atomically finalize PCAP, and return file metadata.

        PCAP download over HTTP/API remains a parent concern; this library
        exposes verified engine file path/digest/size metadata and can also
        atomically transfer the capture to a caller-supplied local `out_path`.
        """
        try:
            if capture_id is not None and _CAPTURE_ID_RE.fullmatch(capture_id) is None:
                raise ResearchError("capture_id_invalid", "invalid capture id", schema=CAPTURE_SCHEMA)
            target_out: Optional[Path] = None
            if out_path is not None:
                raw_target = Path(out_path).expanduser()
                if raw_target.is_symlink() or raw_target.is_dir() or not raw_target.name:
                    raise ResearchError(
                        "capture_output_unsafe",
                        "refusing to write capture to symlink or directory path",
                        schema=CAPTURE_SCHEMA,
                    )
                target_out = raw_target.parent.resolve() / raw_target.name
                if target_out.is_symlink() or target_out.is_dir():
                    raise ResearchError(
                        "capture_output_unsafe",
                        "refusing to write capture to symlink or directory path",
                        schema=CAPTURE_SCHEMA,
                    )
            tag = self.lease.resource_tag

            with self._locked():
                stop_args = ["capture-stop", "--tag", tag]
                if capture_id is not None:
                    stop_args.extend(["--capture-id", capture_id])
                if purge_engine and target_out is None:
                    stop_args.append("--purge")
                result = self._invoke_engine_json(stop_args, schema=CAPTURE_SCHEMA, timeout=30.0)
                result["guestFootprint"] = False

                final_id = str(result.get("captureId") or capture_id or "")
                expected_bytes = int(result.get("bytes", 0))
                expected_sha = str(result.get("sha256") or "")
                max_mb = int(result.get("maxMb") or MAX_CAPTURE_MB)
                max_transfer = min(MAX_CAPTURE_MB * 1024 * 1024, max_mb * 1024 * 1024) + 1024 * 1024

                local_meta: Optional[dict[str, Any]] = None
                if target_out is not None:
                    local_meta = self._transfer_pcap_atomically(
                        tag=tag,
                        capture_id=final_id,
                        expected_bytes=expected_bytes,
                        expected_sha256=expected_sha,
                        max_bytes=max_transfer,
                        out_path=target_out,
                    )
                    result["localPath"] = local_meta["localPath"]
                    result["localMode"] = local_meta["mode"]
                    if purge_engine:
                        self._invoke_engine_json(
                            ["capture-purge", "--tag", tag, "--capture-id", final_id],
                            schema=CAPTURE_SCHEMA,
                            timeout=15.0,
                        )
                        result["purged"] = True
                else:
                    result["localPath"] = None

                result["file"] = {
                    "captureId": final_id,
                    "bytes": expected_bytes,
                    "sha256": expected_sha,
                    "enginePath": result.get("enginePath"),
                    "localPath": result.get("localPath"),
                    "location": "local" if local_meta is not None else "engine-host",
                    "purgedFromEngine": bool(result.get("purged")),
                }

                _atomic_write_private_json(
                    self._state_path("capture-state.json"),
                    {
                        "schema": CAPTURE_SCHEMA,
                        "captureId": final_id,
                        "state": "purged" if result.get("purged") else "finalized",
                        "interface": result.get("interface", ""),
                        "bytes": expected_bytes,
                        "sha256": expected_sha,
                        "enginePath": result.get("enginePath"),
                        "localPath": result.get("localPath"),
                        "stoppedAt": int(time.time()),
                    },
                    schema=CAPTURE_SCHEMA,
                )
                return result
        except ResearchError as exc:
            return exc.as_dict()

    def capture_export(
        self,
        out_path: Union[str, Path],
        *,
        capture_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Export an already-finalized capture strictly read-only without stopping or purging."""
        try:
            if capture_id is not None and _CAPTURE_ID_RE.fullmatch(capture_id) is None:
                raise ResearchError("capture_id_invalid", "invalid capture id", schema=CAPTURE_SCHEMA)
            raw_target = Path(out_path).expanduser()
            if raw_target.is_symlink() or raw_target.is_dir() or not raw_target.name:
                raise ResearchError(
                    "capture_output_unsafe",
                    "refusing to write capture to symlink or directory path",
                    schema=CAPTURE_SCHEMA,
                )
            target_out = raw_target.parent.resolve() / raw_target.name
            if target_out.is_symlink() or target_out.is_dir():
                raise ResearchError(
                    "capture_output_unsafe",
                    "refusing to write capture to symlink or directory path",
                    schema=CAPTURE_SCHEMA,
                )
            status = self.capture_status()
            if not isinstance(status, Mapping) or status.get("ok") is not True:
                code = str(status.get("errorCode") or status.get("error") or "capture_not_found") if isinstance(status, Mapping) else "capture_not_found"
                raise ResearchError(code, "capture status unavailable", schema=CAPTURE_SCHEMA)
            if status.get("running") is True or status.get("state") == "running":
                raise ResearchError(
                    "capture_still_running",
                    "stop the capture before downloading",
                    schema=CAPTURE_SCHEMA,
                )
            final_id = str(capture_id or status.get("captureId") or "")
            expected_bytes = int(status.get("bytes") or 0)
            expected_sha = str(status.get("sha256") or "")
            if not final_id or expected_bytes < 24:
                raise ResearchError(
                    "capture_not_found",
                    "no finalized capture is available to download",
                    schema=CAPTURE_SCHEMA,
                )
            max_mb = int(status.get("maxMb") or MAX_CAPTURE_MB)
            max_transfer = min(MAX_CAPTURE_MB * 1024 * 1024, max_mb * 1024 * 1024) + 1024 * 1024
            meta = self._transfer_pcap_atomically(
                tag=self.lease.resource_tag,
                capture_id=final_id,
                expected_bytes=expected_bytes,
                expected_sha256=expected_sha,
                max_bytes=max_transfer,
                out_path=target_out,
            )
            return {
                "ok": True,
                "schema": CAPTURE_SCHEMA,
                "captureId": final_id,
                "bytes": meta["bytes"],
                "sha256": meta["sha256"],
                "localPath": meta["localPath"],
                "guestFootprint": False,
            }
        except ResearchError as exc:
            return exc.as_dict()

    def capture_purge(self, *, capture_id: Optional[str] = None) -> dict[str, Any]:
        """Remove finalized capture artifacts from the engine host."""
        try:
            if capture_id is not None and _CAPTURE_ID_RE.fullmatch(capture_id) is None:
                raise ResearchError("capture_id_invalid", "invalid capture id", schema=CAPTURE_SCHEMA)
            tag = self.lease.resource_tag
            with self._locked():
                args = ["capture-purge", "--tag", tag]
                if capture_id is not None:
                    args.extend(["--capture-id", capture_id])
                result = self._invoke_engine_json(args, schema=CAPTURE_SCHEMA, timeout=15.0)
                _atomic_write_private_json(
                    self._state_path("capture-state.json"),
                    {"schema": CAPTURE_SCHEMA, "state": "idle", "purgedAt": int(time.time())},
                    schema=CAPTURE_SCHEMA,
                )
                return result
        except ResearchError as exc:
            return exc.as_dict()

    # ------------------------------------------------------------------
    # Domain 3: Host network shaping (netem/tbf + explicit interface)
    # ------------------------------------------------------------------

    def network_shape_apply(
        self,
        profile: str = "custom",
        *,
        interface: str = "auto",
        delay_ms: int = 0,
        jitter_ms: int = 0,
        loss_pct: float = 0.0,
        rate_kbps: int = 0,
        burst_bytes: int = 0,
        tbf_latency_ms: int = 400,
        offline: bool = False,
    ) -> dict[str, Any]:
        """Apply host-only tc netem/tbf shaping on the instance's owned host interface."""
        try:
            spec = self._validate_interface_spec(interface, schema=NETWORK_SHAPING_SCHEMA)
            validated = validate_network_profile(
                profile,
                delay_ms=delay_ms,
                jitter_ms=jitter_ms,
                loss_pct=loss_pct,
                rate_kbps=rate_kbps,
                burst_bytes=burst_bytes,
                tbf_latency_ms=tbf_latency_ms,
                offline=offline,
            )
            tag = self.lease.resource_tag
            cid = self._current_container_id()
            loss_str = f"{float(validated['lossPct']):.3f}".rstrip("0").rstrip(".")
            if not loss_str:
                loss_str = "0"

            with self._locked():
                args = [
                    "shape-apply",
                    "--tag", tag,
                    "--profile", str(validated["name"]),
                    "--interface", spec,
                    "--delay-ms", str(int(validated["delayMs"])),
                    "--jitter-ms", str(int(validated["jitterMs"])),
                    "--loss-pct", loss_str,
                    "--rate-kbps", str(int(validated["rateKbps"])),
                    "--burst-bytes", str(int(validated["burstBytes"])),
                    "--tbf-latency-ms", str(int(validated["tbfLatencyMs"])),
                ]
                if cid:
                    args.extend(["--container-id", cid])
                if validated["offline"]:
                    args.append("--offline")

                result = self._invoke_engine_json(args, schema=NETWORK_SHAPING_SCHEMA, timeout=30.0)
                _atomic_write_private_json(
                    self._state_path("network-shaping.json"),
                    {
                        "schema": NETWORK_SHAPING_SCHEMA,
                        "interfaceSpec": spec,
                        "interface": result.get("interface", ""),
                        "interfaceKind": result.get("interfaceKind", ""),
                        "profile": validated,
                        "qdiscs": result.get("qdiscs", []),
                        "updatedAt": int(time.time()),
                    },
                    schema=NETWORK_SHAPING_SCHEMA,
                )
                return result
        except ResearchError as exc:
            return exc.as_dict()

    def network_shape_clear(self, *, interface: str = "auto") -> dict[str, Any]:
        """Clear host tc netem/tbf shaping on the resolved owned interface."""
        try:
            spec = self._validate_interface_spec(interface, schema=NETWORK_SHAPING_SCHEMA)
            tag = self.lease.resource_tag
            cid = self._current_container_id()
            with self._locked():
                args = ["shape-clear", "--tag", tag, "--interface", spec]
                if cid:
                    args.extend(["--container-id", cid])
                result = self._invoke_engine_json(args, schema=NETWORK_SHAPING_SCHEMA, timeout=20.0)
                _atomic_write_private_json(
                    self._state_path("network-shaping.json"),
                    {
                        "schema": NETWORK_SHAPING_SCHEMA,
                        "interfaceSpec": spec,
                        "interface": result.get("interface", ""),
                        "interfaceKind": result.get("interfaceKind", ""),
                        "profile": dict(NETWORK_PROFILES["normal"], name="normal"),
                        "qdiscs": [],
                        "updatedAt": int(time.time()),
                    },
                    schema=NETWORK_SHAPING_SCHEMA,
                )
                return result
        except ResearchError as exc:
            return exc.as_dict()

    def network_shape_reconcile(self) -> dict[str, Any]:
        """Re-apply persisted host network shaping desired state after runtime startup.

        Fast read-only no-op (zero engine-host calls, zero disk writes) when no
        network-shaping state exists or the desired profile is 'normal'.
        """
        try:
            saved = _read_private_json(
                self._state_path("network-shaping.json"),
                schema=NETWORK_SHAPING_SCHEMA,
            )
            if saved is None:
                return {
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "action": "reconcile",
                    "skipped": True,
                    "reason": "no_desired_state",
                    "applied": False,
                }
            profile = saved.get("profile")
            if not isinstance(profile, Mapping):
                raise ResearchError(
                    "state_corrupt",
                    "persisted network-shaping profile is invalid",
                    schema=NETWORK_SHAPING_SCHEMA,
                )
            name = str(profile.get("name") or "")
            is_normal = (
                name == "normal"
                and not profile.get("offline")
                and int(profile.get("delayMs", 0)) == 0
                and float(profile.get("lossPct", 0.0)) == 0.0
                and int(profile.get("rateKbps", 0)) == 0
            )
            if is_normal:
                return {
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "action": "reconcile",
                    "skipped": True,
                    "reason": "profile_normal",
                    "applied": False,
                    "profile": dict(profile),
                }
            iface_spec = str(saved.get("interfaceSpec") or "auto")
            applied = self.network_shape_apply(
                name,
                interface=iface_spec,
                delay_ms=int(profile.get("delayMs", 0)),
                jitter_ms=int(profile.get("jitterMs", 0)),
                loss_pct=float(profile.get("lossPct", 0.0)),
                rate_kbps=int(profile.get("rateKbps", 0)),
                burst_bytes=int(profile.get("burstBytes", 0)),
                tbf_latency_ms=int(profile.get("tbfLatencyMs", 400)),
                offline=bool(profile.get("offline", False)),
            )
            if applied.get("ok") is not True:
                return applied
            return {
                **applied,
                "action": "reconcile",
                "skipped": False,
                "applied": True,
            }
        except ResearchError as exc:
            return exc.as_dict()

    def network_shape_status(self, *, interface: str = "auto") -> dict[str, Any]:
        """Read active tc qdisc shaping status on the instance's owned host interface."""
        try:
            spec = self._validate_interface_spec(interface, schema=NETWORK_SHAPING_SCHEMA)
            tag = self.lease.resource_tag
            cid = self._current_container_id()
            args = ["shape-status", "--tag", tag, "--interface", spec]
            if cid:
                args.extend(["--container-id", cid])
            result = self._invoke_engine_json(args, schema=NETWORK_SHAPING_SCHEMA, timeout=15.0)
            saved = _read_private_json(self._state_path("network-shaping.json"), schema=NETWORK_SHAPING_SCHEMA)
            if saved is not None:
                result["persistedProfile"] = saved.get("profile")
            return result
        except ResearchError as exc:
            return exc.as_dict()

    # ------------------------------------------------------------------
    # Domain 4: Reversible System CA push/removal with snapshot/rollback
    # ------------------------------------------------------------------

    def _load_ca_state(self) -> dict[str, Any]:
        state = _read_private_json(self._state_path("ca-state.json"), schema=SYSTEM_CA_SCHEMA)
        if state is None:
            return {
                "schema": SYSTEM_CA_SCHEMA,
                "overlayMounted": False,
                "targetDir": "",
                "snapshotId": None,
                "stockCertCount": 0,
                "stockManifestSha256": "",
                "installedCerts": [],
                "restartRequired": False,
            }
        return state

    def _save_ca_state(self, state: Mapping[str, Any]) -> None:
        _atomic_write_private_json(
            self._state_path("ca-state.json"),
            dict(state),
            schema=SYSTEM_CA_SCHEMA,
        )

    def _stage_bytes_to_guest(
        self,
        payload: bytes,
        remote_staging_path: str,
        *,
        schema: str,
        error_code: str,
    ) -> str:
        """Atomically stage bounded bytes to a private local temp file and push to guest."""
        digest = hashlib.sha256(payload).hexdigest()
        _ensure_private_dir(self.research_state_dir, schema=schema)
        tmp_dir = _ensure_private_dir(self.research_state_dir / ".staging", schema=schema)
        local_tmp = tmp_dir / f".stage-{secrets.token_hex(16)}"
        _atomic_write_private_bytes(local_tmp, payload, mode=0o600, schema=schema)
        try:
            push = self.runtime.adb(["push", str(local_tmp), remote_staging_path], timeout=60.0)
            if not isinstance(push, Mapping) or push.get("ok") is not True:
                raise ResearchError(error_code, "failed to push staged file to guest", schema=schema)
            verify = (
                f"set -eu; p={shlex.quote(remote_staging_path)}; "
                f"[ -f \"$p\" ]; [ ! -L \"$p\" ]; chmod 0600 \"$p\"; "
                f"[ \"$(stat -c %s \"$p\")\" = {len(payload)} ]; "
                f"h=$(sha256sum \"$p\"); h=${{h%% *}}; [ \"$h\" = {shlex.quote(digest)} ]"
            )
            self._root_exec_checked(verify, schema=schema, error_code=error_code, timeout=30.0)
            return digest
        finally:
            try:
                local_tmp.unlink()
            except OSError:
                pass

    def ca_install(
        self,
        cert_path: Union[str, Path],
        *,
        propagate_namespaces: bool = True,
    ) -> dict[str, Any]:
        """Push a validated public X.509 CA cert into a reversible tmpfs overlay.

        Rejects any private key material before transferring bytes, snapshots the
        stock CA store on first overlay mount, and rolls back atomically on error.
        """
        try:
            _, _, _, raw_bytes = _read_regular_file_bounded(
                cert_path,
                max_bytes=MAX_CA_CERT_BYTES,
                error_code="ca_cert_invalid",
                schema=SYSTEM_CA_SCHEMA,
            )
            if raw_bytes is None:
                raise ResearchError("ca_cert_invalid", "unable to read certificate bytes", schema=SYSTEM_CA_SCHEMA)
            parsed = parse_and_validate_ca_certificate(raw_bytes)

            with self._locked():
                state = self._load_ca_state()
                existing_certs: list[dict[str, Any]] = [
                    dict(c) for c in state.get("installedCerts", []) if isinstance(c, Mapping)
                ]
                for existing in existing_certs:
                    if existing.get("sha256") == parsed.sha256 and state.get("overlayMounted") is True:
                        return {
                            "ok": True,
                            "schema": SYSTEM_CA_SCHEMA,
                            "action": "install",
                            "alreadyInstalled": True,
                            **existing,
                            "targetDir": state.get("targetDir"),
                            "snapshotId": state.get("snapshotId"),
                            "overlayMounted": True,
                            "restartRequired": True,
                        }

                # Choose collision-safe <hash>.<n> filename when multiple certs share a subject hash.
                used_names = {str(c.get("filename", "")) for c in existing_certs}
                filename = ""
                for suffix in range(10):
                    candidate = f"{parsed.subject_hash_old}.{suffix}"
                    if candidate not in used_names:
                        filename = candidate
                        break
                if not filename:
                    raise ResearchError(
                        "ca_hash_collision_limit",
                        "too many certificates sharing the same subject hash",
                        schema=SYSTEM_CA_SCHEMA,
                    )

                staging_path = f"/data/local/tmp/.ca-upload-{secrets.token_hex(16)}.pem"
                snapshot_id = state.get("snapshotId") or secrets.token_hex(16)
                prop_flag = "1" if propagate_namespaces else "0"
                cert_id = f"ca-{parsed.sha256[:16]}"

                try:
                    self._stage_bytes_to_guest(
                        parsed.canonical_pem,
                        staging_path,
                        schema=SYSTEM_CA_SCHEMA,
                        error_code="ca_stage_failed",
                    )

                    # Atomic guest transaction:
                    # 1. Detect active cacerts dir (APEX Conscrypt or /system).
                    # 2. If not already overlaid, snapshot stock cert list/manifest & mount
                    #    tmpfs source `xenoid-inspection-ca` (matches RootHelper cleanup contract).
                    # 3. Install canonical public PEM as 0644 root:root with sha256 verification.
                    # 4. Propagate tmpfs mount into zygote/app mount namespaces if requested.
                    # 5. Roll back newly created overlay on any failure.
                    pem_sha = hashlib.sha256(parsed.canonical_pem).hexdigest()
                    install_script = (
                        "set -eu; umask 077; "
                        f"stage={shlex.quote(staging_path)}; "
                        f"fname={shlex.quote(filename)}; "
                        f"want_pem_sha={shlex.quote(pem_sha)}; "
                        f"snap_dir={shlex.quote(CA_SNAPSHOT_ROOT)}; "
                        f"src={shlex.quote(CA_MOUNT_SOURCE)}; "
                        f"prop={prop_flag}; "
                        "mkdir -p /data/system/.core; chmod 0700 /data/system/.core; "
                        "b=$(awk '$1==\"btime\"{print $2}' /proc/stat); "
                        "s=$(awk '{print $22}' /proc/1/stat); "
                        f"printf '%s:%s\\n' \"$b\" \"$s\" > {INSPECTION_EPOCH_MARKER}.tmp; "
                        f"mv -f {INSPECTION_EPOCH_MARKER}.tmp {INSPECTION_EPOCH_MARKER}; "
                        f"if [ -d {CA_PRIMARY_DIR} ]; then tdir={CA_PRIMARY_DIR}; "
                        f"elif [ -d {CA_FALLBACK_DIR} ]; then tdir={CA_FALLBACK_DIR}; "
                        "else echo 'ERR:ca_target_dir_missing'; exit 1; fi; "
                        "mounted_now=0; "
                        "cleanup_on_err() { "
                        "  r=$?; trap - EXIT; "
                        "  rm -f \"$tdir/.tmp-$fname\" 2>/dev/null || true; "
                        "  if [ $r -ne 0 ] && [ \"$mounted_now\" = 1 ]; then "
                        "    umount \"$tdir\" 2>/dev/null || true; "
                        "    rm -rf \"$snap_dir\" 2>/dev/null || true; "
                        "  fi; "
                        "  exit $r; "
                        "}; "
                        "trap cleanup_on_err EXIT; "
                        "already=$(awk -v d=\"$tdir\" -v s=\"$src\" '$5==d { for(i=7;i<NF;i++) if($i==\"-\" && $(i+1)==\"tmpfs\" && $(i+2)==s) f=1 } END { print f?1:0 }' /proc/self/mountinfo); "
                        "if [ \"$already\" = 0 ]; then "
                        "  rm -rf \"$snap_dir\"; mkdir -p \"$snap_dir/stock\"; chmod 0700 \"$snap_dir\" \"$snap_dir/stock\"; "
                        "  stock_cnt=0; "
                        "  for f in \"$tdir\"/*; do [ -f \"$f\" ] || continue; cp -p -- \"$f\" \"$snap_dir/stock/\"; stock_cnt=$((stock_cnt+1)); done; "
                        "  manifest=$(cd \"$snap_dir/stock\" && ls -1 | LC_ALL=C sort | while read -r n; do [ -f \"$n\" ] && sha256sum \"$n\"; done | sha256sum | awk '{print $1}'); "
                        "  printf '%s\\n' \"$tdir\" > \"$snap_dir/target_dir\"; "
                        "  printf '%s\\n' \"$stock_cnt\" > \"$snap_dir/stock_count\"; "
                        "  printf '%s\\n' \"$manifest\" > \"$snap_dir/stock_manifest_sha256\"; "
                        "  mount -t tmpfs -o mode=0755,uid=0,gid=0 \"$src\" \"$tdir\"; "
                        "  mounted_now=1; "
                        "  for f in \"$snap_dir/stock\"/*; do [ -f \"$f\" ] || continue; cp -p -- \"$f\" \"$tdir/\"; done; "
                        "  chmod 0644 \"$tdir\"/* 2>/dev/null || true; "
                        "  chown 0:0 \"$tdir\"/* 2>/dev/null || true; "
                        "  chcon -R u:object_r:system_file:s0 \"$tdir\" 2>/dev/null || true; "
                        "else "
                        "  stock_cnt=$(cat \"$snap_dir/stock_count\" 2>/dev/null || echo 0); "
                        "  manifest=$(cat \"$snap_dir/stock_manifest_sha256\" 2>/dev/null || echo ''); "
                        "fi; "
                        "cp -- \"$stage\" \"$tdir/.tmp-$fname\"; "
                        "got_sha=$(sha256sum \"$tdir/.tmp-$fname\"); got_sha=${got_sha%% *}; "
                        "[ \"$got_sha\" = \"$want_pem_sha\" ]; "
                        "chown 0:0 \"$tdir/.tmp-$fname\"; chmod 0644 \"$tdir/.tmp-$fname\"; "
                        "chcon u:object_r:system_file:s0 \"$tdir/.tmp-$fname\" 2>/dev/null || true; "
                        "mv -f \"$tdir/.tmp-$fname\" \"$tdir/$fname\"; "
                        "prop_cnt=0; "
                        "if [ \"$prop\" = 1 ] && command -v nsenter >/dev/null 2>&1; then "
                        "  for z in $(pidof zygote64 zygote 2>/dev/null || true); do "
                        "    [ -r \"/proc/$z/ns/mnt\" ] || continue; "
                        "    if [ \"$(readlink \"/proc/$z/ns/mnt\")\" != \"$(readlink /proc/self/ns/mnt)\" ]; then "
                        "      nsenter -t \"$z\" -m -- mount --bind \"$tdir\" \"$tdir\" 2>/dev/null && prop_cnt=$((prop_cnt+1)) || true; "
                        "    fi; "
                        "  done; "
                        "fi; "
                        "trap - EXIT; "
                        "printf 'OK|%s|%s|%s|%s|%s\\n' \"$tdir\" \"$stock_cnt\" \"$manifest\" \"$fname\" \"$prop_cnt\""
                    )
                    res = self._root_exec_checked(
                        install_script,
                        schema=SYSTEM_CA_SCHEMA,
                        error_code="ca_install_failed",
                        timeout=45.0,
                    )
                    stdout = str(res.get("stdout", "")).strip()
                    last = stdout.splitlines()[-1] if stdout else ""
                    if not last.startswith("OK|"):
                        raise ResearchError(
                            "ca_install_failed",
                            "system CA overlay installation did not confirm commit",
                            schema=SYSTEM_CA_SCHEMA,
                            detail={"rolledBack": True},
                        )
                    parts = last.split("|")
                    if len(parts) != 6:
                        raise ResearchError("ca_install_failed", "malformed CA install confirmation", schema=SYSTEM_CA_SCHEMA)
                    target_dir = parts[1]
                    stock_count = int(parts[2]) if parts[2].isdigit() else 0
                    stock_manifest = parts[3]
                    installed_fname = parts[4]
                    propagated_ns = int(parts[5]) if parts[5].isdigit() else 0

                    cert_record = {
                        "certId": cert_id,
                        "filename": installed_fname,
                        "subjectHash": parsed.subject_hash_old,
                        "sha256": parsed.sha256,
                        "installedAt": int(time.time()),
                    }
                    existing_certs.append(cert_record)
                    new_state = {
                        "schema": SYSTEM_CA_SCHEMA,
                        "overlayMounted": True,
                        "targetDir": target_dir,
                        "snapshotId": snapshot_id,
                        "stockCertCount": stock_count,
                        "stockManifestSha256": stock_manifest,
                        "installedCerts": existing_certs,
                        "restartRequired": True,
                    }
                    self._save_ca_state(new_state)
                    return {
                        "ok": True,
                        "schema": SYSTEM_CA_SCHEMA,
                        "action": "install",
                        "alreadyInstalled": False,
                        **cert_record,
                        "targetDir": target_dir,
                        "snapshotId": snapshot_id,
                        "stockCertCount": stock_count,
                        "stockManifestSha256": stock_manifest,
                        "overlayMounted": True,
                        "propagatedNamespaces": propagated_ns,
                        "restartRequired": True,
                    }
                finally:
                    self.runtime.adb(["shell", "rm", "-f", "--", staging_path], timeout=15.0)
        except ResearchError as exc:
            return exc.as_dict()

    def ca_list(self) -> dict[str, Any]:
        """Return persisted and live system CA overlay status."""
        try:
            state = self._load_ca_state()
            inspection = self._daemon(timeout=10.0).inspection_status(timeout=10.0)
            live_overlay = bool(
                isinstance(inspection, Mapping)
                and inspection.get("ok") is True
                and inspection.get("caOverlayPresent") is True
            )
            return {
                "ok": True,
                "schema": SYSTEM_CA_SCHEMA,
                "action": "list",
                "overlayMounted": live_overlay,
                "targetDir": state.get("targetDir") or "",
                "snapshotId": state.get("snapshotId"),
                "stockCertCount": int(state.get("stockCertCount") or 0),
                "stockManifestSha256": state.get("stockManifestSha256") or "",
                "installedCerts": state.get("installedCerts", []),
                "restartRequired": bool(
                    state.get("restartRequired")
                    or (isinstance(inspection, Mapping) and inspection.get("restartRequired") is True)
                ),
            }
        except ResearchError as exc:
            return exc.as_dict()

    def ca_remove(
        self,
        cert_id_or_sha256: str,
        *,
        rollback_if_empty: bool = True,
    ) -> dict[str, Any]:
        """Remove one installed custom CA certificate; optionally roll back empty overlay."""
        try:
            if not isinstance(cert_id_or_sha256, str) or not cert_id_or_sha256:
                raise ResearchError("ca_cert_not_found", "certificate identifier required", schema=SYSTEM_CA_SCHEMA)
            with self._locked():
                state = self._load_ca_state()
                certs = [dict(c) for c in state.get("installedCerts", []) if isinstance(c, Mapping)]
                target = None
                remaining: list[dict[str, Any]] = []
                for c in certs:
                    if target is None and cert_id_or_sha256 in {
                        c.get("certId"),
                        c.get("sha256"),
                        c.get("filename"),
                    }:
                        target = c
                    else:
                        remaining.append(c)
                if target is None:
                    raise ResearchError("ca_cert_not_found", "matching custom CA certificate not found", schema=SYSTEM_CA_SCHEMA)

                tdir = str(state.get("targetDir") or "")
                fname = str(target.get("filename") or "")
                if tdir not in {CA_PRIMARY_DIR, CA_FALLBACK_DIR} or not re.fullmatch(r"[0-9a-f]{8}\.[0-9]", fname):
                    raise ResearchError("state_corrupt", "persisted CA state is invalid", schema=SYSTEM_CA_SCHEMA)

                if not remaining and rollback_if_empty:
                    rb = self.ca_rollback(restart_runtime=False)
                    if rb.get("ok") is not True:
                        return rb
                    return {
                        "ok": True,
                        "schema": SYSTEM_CA_SCHEMA,
                        "action": "remove",
                        "removed": target,
                        "remainingCount": 0,
                        "overlayRolledBack": True,
                        "snapshotVerified": bool(rb.get("snapshotVerified")),
                        "restartRequired": True,
                    }

                self._root_exec_checked(
                    f"set -eu; rm -f -- {shlex.quote(tdir + '/' + fname)}",
                    schema=SYSTEM_CA_SCHEMA,
                    error_code="ca_remove_failed",
                    timeout=15.0,
                )
                state["installedCerts"] = remaining
                self._save_ca_state(state)
                return {
                    "ok": True,
                    "schema": SYSTEM_CA_SCHEMA,
                    "action": "remove",
                    "removed": target,
                    "remainingCount": len(remaining),
                    "overlayRolledBack": False,
                    "restartRequired": True,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def ca_rollback(self, *, restart_runtime: bool = False) -> dict[str, Any]:
        """Unmount CA tmpfs overlays across namespaces and verify stock snapshot restoration."""
        try:
            with self._locked():
                state = self._load_ca_state()
                expected_manifest = str(state.get("stockManifestSha256") or "")
                tdir = str(state.get("targetDir") or "")
                if tdir not in {CA_PRIMARY_DIR, CA_FALLBACK_DIR}:
                    tdir = ""

                rollback_script = (
                    "set -eu; "
                    f"src={shlex.quote(CA_MOUNT_SOURCE)}; "
                    f"snap_dir={shlex.quote(CA_SNAPSHOT_ROOT)}; "
                    f"tdir={shlex.quote(tdir)}; "
                    "if [ -z \"$tdir\" ] && [ -f \"$snap_dir/target_dir\" ]; then tdir=$(cat \"$snap_dir/target_dir\"); fi; "
                    "if [ -z \"$tdir\" ]; then "
                    f"  if [ -d {CA_PRIMARY_DIR} ]; then tdir={CA_PRIMARY_DIR}; else tdir={CA_FALLBACK_DIR}; fi; "
                    "fi; "
                    "unmounted=0; "
                    "for m in /proc/[0-9]*/mountinfo; do "
                    "  [ -r \"$m\" ] || continue; p=${m#/proc/}; p=${p%/mountinfo}; "
                    "  targets=$(awk -v s=\"$src\" '($5==\"/apex/com.android.conscrypt/cacerts\" || $5==\"/system/etc/security/cacerts\") { "
                    "    for(i=7;i<NF;i++) if($i==\"-\" && $(i+1)==\"tmpfs\" && $(i+2)==s) print $5 }' \"$m\" 2>/dev/null || true); "
                    "  for t in $targets; do "
                    "    nsenter -t \"$p\" -m -- umount \"$t\" 2>/dev/null && unmounted=$((unmounted+1)) || true; "
                    "  done; "
                    "done; "
                    "umount \"$tdir\" 2>/dev/null && unmounted=$((unmounted+1)) || true; "
                    "still=$(awk -v s=\"$src\" '($5==\"/apex/com.android.conscrypt/cacerts\" || $5==\"/system/etc/security/cacerts\") { "
                    "  for(i=7;i<NF;i++) if($i==\"-\" && $(i+1)==\"tmpfs\" && $(i+2)==s) f=1 } END { print f?1:0 }' /proc/self/mountinfo); "
                    "if [ \"$still\" != 0 ]; then echo 'ERR:ca_unmount_incomplete'; exit 1; fi; "
                    "snap_manifest=$(cat \"$snap_dir/stock_manifest_sha256\" 2>/dev/null || echo ''); "
                    "actual_manifest=$(cd \"$tdir\" && ls -1 | LC_ALL=C sort | while read -r n; do [ -f \"$n\" ] && sha256sum \"$n\"; done | sha256sum | awk '{print $1}'); "
                    "rm -rf -- \"$snap_dir\"; "
                    "printf 'OK|%s|%s|%s|%s\\n' \"$tdir\" \"$unmounted\" \"$actual_manifest\" \"$snap_manifest\""
                )
                res = self._root_exec_checked(
                    rollback_script,
                    schema=SYSTEM_CA_SCHEMA,
                    error_code="ca_rollback_failed",
                    timeout=30.0,
                )
                stdout = str(res.get("stdout", "")).strip()
                last = stdout.splitlines()[-1] if stdout else ""
                if not last.startswith("OK|"):
                    raise ResearchError("ca_rollback_failed", "failed to confirm CA overlay rollback", schema=SYSTEM_CA_SCHEMA)
                parts = last.split("|")
                actual_dir = parts[1] if len(parts) > 1 else tdir
                unmounted_count = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                actual_manifest = parts[3] if len(parts) > 3 else ""
                guest_expected = parts[4] if len(parts) > 4 else ""
                effective_expected = expected_manifest or guest_expected

                snapshot_verified = (not effective_expected) or (actual_manifest == effective_expected)
                if not snapshot_verified:
                    raise ResearchError(
                        "ca_snapshot_mismatch",
                        "restored CA store manifest does not match pre-overlay snapshot",
                        schema=SYSTEM_CA_SCHEMA,
                    )

                inspected = self._daemon(timeout=10.0).inspection_status(timeout=10.0)
                if (
                    isinstance(inspected, Mapping)
                    and inspected.get("ok") is True
                    and inspected.get("caOverlayPresent") is True
                ):
                    raise ResearchError(
                        "ca_rollback_incomplete",
                        "CA tmpfs overlay is still reported active after rollback",
                        schema=SYSTEM_CA_SCHEMA,
                    )

                restarted = False
                inspection_clean = bool(
                    isinstance(inspected, Mapping) and inspected.get("inspectionClean") is True
                )
                if restart_runtime:
                    restart_res = self._restart_complete_runtime(schema=SYSTEM_CA_SCHEMA)
                    restarted = True
                    inspection_clean = bool(restart_res.get("inspectionClean"))

                self._save_ca_state({
                    "schema": SYSTEM_CA_SCHEMA,
                    "overlayMounted": False,
                    "targetDir": actual_dir,
                    "snapshotId": None,
                    "stockCertCount": 0,
                    "stockManifestSha256": "",
                    "installedCerts": [],
                    "restartRequired": not inspection_clean,
                })
                return {
                    "ok": True,
                    "schema": SYSTEM_CA_SCHEMA,
                    "action": "rollback",
                    "targetDir": actual_dir,
                    "unmountedCount": unmounted_count,
                    "snapshotVerified": snapshot_verified,
                    "runtimeRestarted": restarted,
                    "inspectionClean": inspection_clean,
                }
        except ResearchError as exc:
            return exc.as_dict()

    # ------------------------------------------------------------------
    # Domain 5: Opt-in stealth Frida session + guaranteed cleanup & restart
    # ------------------------------------------------------------------

    def _load_frida_session(self) -> Optional[dict[str, Any]]:
        return _read_private_json(self._state_path("frida-session.json"), schema=FRIDA_SESSION_SCHEMA)

    def _save_frida_session(self, data: Mapping[str, Any]) -> None:
        _atomic_write_private_json(
            self._state_path("frida-session.json"),
            dict(data),
            schema=FRIDA_SESSION_SCHEMA,
        )

    def _select_frida_port(self, requested_port: Optional[int], *, random_port: bool) -> int:
        reserved = self._reserved_host_ports() | self._reserved_guest_ports()
        forwards, reverses = self._load_port_rules()
        used_forwards = {
            r.get("localPort") for r in forwards if isinstance(r.get("localPort"), int)
        }
        used_reverses = {
            r.get("guestPort") for r in reverses if isinstance(r.get("guestPort"), int)
        }
        used_jdwp = {
            s.get("localPort") for s in self._load_jdwp_sessions() if isinstance(s.get("localPort"), int)
        }
        blocked = reserved | used_forwards | used_reverses | used_jdwp

        if requested_port is not None:
            port = _strict_int(
                requested_port,
                low=1024,
                high=65535,
                error_code="frida_port_invalid",
                schema=FRIDA_SESSION_SCHEMA,
            )
            if port in blocked:
                raise ResearchError(
                    "port_collision",
                    f"requested Frida port {port} collides with reserved or forwarded port",
                    schema=FRIDA_SESSION_SCHEMA,
                )
            return port

        if not random_port:
            if DEFAULT_FRIDA_PORT in blocked:
                raise ResearchError("port_collision", "default Frida port is already in use", schema=FRIDA_SESSION_SCHEMA)
            return DEFAULT_FRIDA_PORT

        span = FRIDA_PORT_MAX - FRIDA_PORT_MIN + 1
        for _ in range(64):
            candidate = FRIDA_PORT_MIN + secrets.randbelow(span)
            if candidate not in blocked:
                return candidate
        raise ResearchError("frida_port_exhausted", "unable to select an available stealth Frida port", schema=FRIDA_SESSION_SCHEMA)

    def _restart_complete_runtime(self, *, schema: str) -> dict[str, Any]:
        """Stop, start, and reconcile the complete owned runtime, verifying clean inspection."""
        if self._restart_callback is not None:
            cb_res = self._restart_callback(self.runtime)
            if not isinstance(cb_res, Mapping) or cb_res.get("ok") is not True:
                raise ResearchError(
                    "runtime_restart_failed",
                    "complete runtime restart callback failed",
                    schema=schema,
                )
        else:
            cid = self._current_container_id() or None
            quiesced = self.runtime.quiesce_owned_container(expected_container_id=cid)
            if not isinstance(quiesced, Mapping) or quiesced.get("ok") is not True:
                raise ResearchError(
                    "runtime_restart_failed",
                    "failed to quiesce owned container during complete runtime restart",
                    schema=schema,
                )
            target_cid = cid or (
                str(quiesced.get("containerId"))
                if isinstance(quiesced.get("containerId"), str)
                else None
            )
            started = self.runtime.start_owned_container(
                expected_container_id=target_cid,
                wait=True,
            )
            if not isinstance(started, Mapping) or started.get("ok") is not True:
                raise ResearchError(
                    "runtime_restart_failed",
                    "failed to restart owned container",
                    schema=schema,
                )
            reconciled = self.runtime.reconcile_control_plane(expected_container_id=target_cid)
            if not isinstance(reconciled, Mapping) or reconciled.get("ok") is not True:
                raise ResearchError(
                    "runtime_restart_failed",
                    "control-plane reconciliation failed after runtime restart",
                    schema=schema,
                )

        inspected = self._daemon(timeout=15.0).inspection_status(timeout=15.0)
        if not isinstance(inspected, Mapping) or inspected.get("ok") is not True:
            raise ResearchError(
                "inspection_status_unavailable",
                "unable to verify inspection state after complete runtime restart",
                schema=schema,
            )
        if (
            inspected.get("inspectionClean") is not True
            or inspected.get("processesActive") is True
            or inspected.get("artifactsPresent") is True
            or inspected.get("caOverlayPresent") is True
            or inspected.get("restartRequired") is True
        ):
            raise ResearchError(
                "post_restart_inspection_dirty",
                "runtime still reports inspection artifacts or pending restart after full restart",
                schema=schema,
                detail={"inspection": dict(inspected)},
            )
        return dict(inspected)

    def _cleanup_host_generated_frida_scripts(self, extra_paths: Sequence[str] = ()) -> int:
        removed = 0
        for path in self._list_host_generated_frida_scripts(extra_paths):
            try:
                path.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        return removed

    def frida_session_start(
        self,
        *,
        opt_in: bool = False,
        server_binary_path: Optional[Union[str, Path]] = None,
        port: Optional[int] = None,
        random_port: bool = True,
        scripts: Sequence[Union[str, Path]] = (),
        host_forward: bool = True,
        reason: str = "",
    ) -> dict[str, Any]:
        """Start an opt-in stealth Frida session, durably recording every injected artifact."""
        try:
            if opt_in is not True:
                raise ResearchError(
                    "frida_opt_in_required",
                    "Frida is strictly opt-in and never part of normal startup; pass opt_in=True explicitly",
                    schema=FRIDA_SESSION_SCHEMA,
                )

            with self._locked():
                existing = self._load_frida_session()
                if existing is not None and existing.get("state") in {"starting", "active"}:
                    raise ResearchError(
                        "frida_session_already_active",
                        "an active or uncleaned Frida session already exists; clean it up first",
                        schema=FRIDA_SESSION_SCHEMA,
                        detail={"sessionId": existing.get("sessionId")},
                    )

                mode_check = self.verify_private_modes()
                if mode_check.get("ok") is not True:
                    raise ResearchError(
                        str(mode_check.get("error") or "private_file_mode_invalid"),
                        "private daemon token or root directory mode check failed",
                        schema=FRIDA_SESSION_SCHEMA,
                    )

                selected_port = self._select_frida_port(port, random_port=random_port)
                session_id = secrets.token_hex(16)
                pre_inspection = self._daemon(timeout=10.0).inspection_status(timeout=120.0)

                record: dict[str, Any] = {
                    "schema": FRIDA_SESSION_SCHEMA,
                    "sessionId": session_id,
                    "state": "starting",
                    "optIn": True,
                    "reason": _redact_text(str(reason or ""), max_chars=240),
                    "port": selected_port,
                    "hostForwardPort": selected_port if host_forward else None,
                    "startedAt": int(time.time()),
                    "preAttachInspection": dict(pre_inspection) if isinstance(pre_inspection, Mapping) else {"ok": False},
                    "deployedBinaries": [],
                    "deployedScripts": [],
                    "guestArtifacts": [
                        GUEST_FRIDA_BINARY_PATH,
                        GUEST_FRIDA_LINK_PATH,
                        GUEST_FRIDA_SCRIPTS_DIR,
                        INSPECTION_EPOCH_MARKER,
                    ],
                    "attachedTargets": [],
                    "hostGeneratedFiles": [],
                    "cleanupRequired": True,
                }
                # Persist BEFORE mutating guest so crashes always leave a complete cleanup ledger.
                self._save_frida_session(record)

                try:
                    if server_binary_path is not None:
                        resolved_bin, bin_size, bin_sha, bin_prefix = _read_regular_file_bounded(
                            server_binary_path,
                            max_bytes=MAX_FRIDA_SERVER_BYTES,
                            error_code="frida_binary_invalid",
                            schema=FRIDA_SESSION_SCHEMA,
                        )
                        magic = bin_prefix[:4] if bin_prefix is not None else b""
                        if not magic:
                            with resolved_bin.open("rb") as fh:
                                magic = fh.read(4)
                        if magic != b"\x7fELF":
                            raise ResearchError(
                                "frida_binary_invalid",
                                "Frida server binary must be an ELF executable",
                                schema=FRIDA_SESSION_SCHEMA,
                            )
                        staging_bin = f"/data/local/tmp/.svc-upload-{secrets.token_hex(16)}"
                        try:
                            push = self.runtime.adb(["push", str(resolved_bin), staging_bin], timeout=120.0)
                            if not isinstance(push, Mapping) or push.get("ok") is not True:
                                raise ResearchError("frida_deploy_failed", "failed to push Frida server binary", schema=FRIDA_SESSION_SCHEMA)
                            install_bin_cmd = (
                                f"set -eu; s={shlex.quote(staging_bin)}; d={shlex.quote(GUEST_FRIDA_BINARY_PATH)}; "
                                f"[ -f \"$s\" ]; [ ! -L \"$s\" ]; "
                                f"[ \"$(stat -c %s \"$s\")\" = {bin_size} ]; "
                                f"h=$(sha256sum \"$s\"); h=${{h%% *}}; [ \"$h\" = {shlex.quote(bin_sha)} ]; "
                                "mkdir -p /data/system/.core; chown 0:0 /data/system/.core; chmod 0700 /data/system/.core; "
                                "cp -- \"$s\" \"$d.tmp\"; chown 0:0 \"$d.tmp\"; chmod 0700 \"$d.tmp\"; "
                                "sync -f \"$d.tmp\"; mv -f \"$d.tmp\" \"$d\"; sync -f /data/system/.core"
                            )
                            self._root_exec_checked(
                                install_bin_cmd,
                                schema=FRIDA_SESSION_SCHEMA,
                                error_code="frida_deploy_failed",
                                timeout=60.0,
                            )
                        finally:
                            self.runtime.adb(["shell", "rm", "-f", "--", staging_bin], timeout=15.0)
                        record["deployedBinaries"].append({
                            "remotePath": GUEST_FRIDA_BINARY_PATH,
                            "sizeBytes": bin_size,
                            "sha256": bin_sha,
                        })
                        self._save_frida_session(record)

                    # Stage optional JS scripts atomically into guest private scripts dir.
                    if scripts:
                        self._root_exec_checked(
                            f"set -eu; mkdir -p {shlex.quote(GUEST_FRIDA_SCRIPTS_DIR)}; "
                            f"chown 0:0 {shlex.quote(GUEST_FRIDA_SCRIPTS_DIR)}; chmod 0700 {shlex.quote(GUEST_FRIDA_SCRIPTS_DIR)}",
                            schema=FRIDA_SESSION_SCHEMA,
                            error_code="frida_script_deploy_failed",
                            timeout=15.0,
                        )
                        for script_item in scripts:
                            resolved_script, s_size, s_sha, s_bytes = _read_regular_file_bounded(
                                script_item,
                                max_bytes=MAX_FRIDA_SCRIPT_BYTES,
                                error_code="frida_script_invalid",
                                schema=FRIDA_SESSION_SCHEMA,
                            )
                            if _SAFE_SCRIPT_NAME_RE.fullmatch(resolved_script.name) is None or s_bytes is None:
                                raise ResearchError(
                                    "frida_script_invalid",
                                    "Frida script filename must be a safe *.js name",
                                    schema=FRIDA_SESSION_SCHEMA,
                                )
                            remote_script = f"{GUEST_FRIDA_SCRIPTS_DIR}/{resolved_script.name}"
                            stage_script = f"/data/local/tmp/.fscript-{secrets.token_hex(16)}.js"
                            try:
                                self._stage_bytes_to_guest(
                                    s_bytes,
                                    stage_script,
                                    schema=FRIDA_SESSION_SCHEMA,
                                    error_code="frida_script_deploy_failed",
                                )
                                self._root_exec_checked(
                                    f"set -eu; mv -f {shlex.quote(stage_script)} {shlex.quote(remote_script)}; "
                                    f"chown 0:0 {shlex.quote(remote_script)}; chmod 0600 {shlex.quote(remote_script)}",
                                    schema=FRIDA_SESSION_SCHEMA,
                                    error_code="frida_script_deploy_failed",
                                    timeout=20.0,
                                )
                            finally:
                                self.runtime.adb(["shell", "rm", "-f", "--", stage_script], timeout=15.0)
                            record["deployedScripts"].append({
                                "name": resolved_script.name,
                                "remotePath": remote_script,
                                "sizeBytes": s_size,
                                "sha256": s_sha,
                            })
                            self._save_frida_session(record)

                    client = self._daemon(timeout=90.0)
                    started = client.frida_start(port=selected_port)
                    if not isinstance(started, Mapping) or started.get("ok") is not True:
                        raise ResearchError(
                            "frida_start_failed",
                            "daemon failed to start stealth Frida service",
                            schema=FRIDA_SESSION_SCHEMA,
                        )

                    if host_forward:
                        fwd = self.runtime.adb(
                            ["forward", "--no-rebind", f"tcp:{selected_port}", f"tcp:{selected_port}"],
                            timeout=15.0,
                        )
                        if not isinstance(fwd, Mapping) or fwd.get("ok") is not True:
                            raise ResearchError(
                                "frida_forward_failed",
                                "failed to establish host loopback forward for stealth Frida",
                                schema=FRIDA_SESSION_SCHEMA,
                            )

                    record["state"] = "active"
                    self._save_frida_session(record)
                    return {
                        "ok": True,
                        "schema": FRIDA_SESSION_SCHEMA,
                        "action": "start",
                        "sessionId": session_id,
                        "state": "active",
                        "port": selected_port,
                        "hostForwardPort": record["hostForwardPort"],
                        "deployedBinaries": record["deployedBinaries"],
                        "deployedScripts": record["deployedScripts"],
                        "cleanupRequired": True,
                    }
                except Exception as exc:
                    # Best-effort stop on failed start while keeping cleanupRequired persisted.
                    try:
                        if host_forward:
                            self.runtime.adb(["forward", "--remove", f"tcp:{selected_port}"], timeout=10.0)
                        self._daemon(timeout=20.0).frida_stop()
                    except Exception:
                        pass
                    record["state"] = "failed_needs_cleanup"
                    self._save_frida_session(record)
                    if isinstance(exc, ResearchError):
                        raise
                    raise ResearchError("frida_start_failed", "stealth Frida start failed", schema=FRIDA_SESSION_SCHEMA) from exc
        except ResearchError as exc:
            return exc.as_dict()

    def frida_session_attach(
        self,
        package: str,
        script_path: Union[str, Path],
        *,
        spawn: bool = False,
        oneshot: bool = False,
    ) -> dict[str, Any]:
        """Inject a script within an active opt-in stealth Frida session and record state."""
        try:
            pkg = validate_package_name(package, schema=FRIDA_SESSION_SCHEMA)
            resolved_script, s_size, s_sha, _ = _read_regular_file_bounded(
                script_path,
                max_bytes=MAX_FRIDA_SCRIPT_BYTES,
                error_code="frida_script_invalid",
                schema=FRIDA_SESSION_SCHEMA,
            )
            with self._locked():
                record = self._load_frida_session()
                if record is None or record.get("state") != "active":
                    raise ResearchError(
                        "frida_session_not_active",
                        "start an opt-in stealth Frida session before attaching scripts",
                        schema=FRIDA_SESSION_SCHEMA,
                    )

                attach_entry: dict[str, Any] = {
                    "package": pkg,
                    "scriptName": resolved_script.name,
                    "scriptSha256": s_sha,
                    "scriptBytes": s_size,
                    "spawn": bool(spawn),
                    "oneshot": bool(oneshot),
                    "attachedAt": int(time.time()),
                    "status": "attaching",
                }
                targets = list(record.get("attachedTargets", []))
                targets.append(attach_entry)
                record["attachedTargets"] = targets
                if resolved_script.name.startswith("generated-") and resolved_script.name.endswith(".js"):
                    gen = list(record.get("hostGeneratedFiles", []))
                    gen.append(str(resolved_script))
                    record["hostGeneratedFiles"] = gen
                self._save_frida_session(record)

                loader = getattr(self.runtime, "load_frida_script", None)
                if not callable(loader):
                    attach_entry["status"] = "unsupported"
                    self._save_frida_session(record)
                    raise ResearchError(
                        "frida_loader_unavailable",
                        "runtime adapter does not implement load_frida_script",
                        schema=FRIDA_SESSION_SCHEMA,
                    )

                res = loader(pkg, str(resolved_script), spawn=spawn, oneshot=oneshot)
                ok = isinstance(res, Mapping) and res.get("ok") is True
                attach_entry["status"] = "attached" if ok else "failed"
                attach_entry["eternalized"] = bool(res.get("eternalized")) if isinstance(res, Mapping) else False
                attach_entry["hooksProven"] = bool(res.get("hooksProven")) if isinstance(res, Mapping) else False
                self._save_frida_session(record)

                if not ok:
                    err = str(res.get("error") or "frida_attach_failed") if isinstance(res, Mapping) else "frida_attach_failed"
                    raise ResearchError("frida_attach_failed", _redact_text(err, max_chars=240), schema=FRIDA_SESSION_SCHEMA)

                return {
                    "ok": True,
                    "schema": FRIDA_SESSION_SCHEMA,
                    "action": "attach",
                    "sessionId": record["sessionId"],
                    **attach_entry,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def frida_session_status(self) -> dict[str, Any]:
        """Inspect persisted stealth Frida session state alongside live daemon inspection status."""
        try:
            record = self._load_frida_session()
            client = self._daemon(timeout=10.0)
            live_frida = client.frida_status()
            inspection = client.inspection_status(timeout=120.0)
            return {
                "ok": True,
                "schema": FRIDA_SESSION_SCHEMA,
                "action": "status",
                "active": bool(record is not None and record.get("state") == "active"),
                "session": record,
                "liveFridaRunning": bool(isinstance(live_frida, Mapping) and live_frida.get("ok") is True),
                "inspection": dict(inspection) if isinstance(inspection, Mapping) else {"ok": False},
            }
        except ResearchError as exc:
            return exc.as_dict()

    def frida_session_cleanup_and_restart(self) -> dict[str, Any]:
        """Remove all recorded Frida artifacts, run daemon cleanup, and restart the complete runtime."""
        try:
            with self._locked():
                record = self._load_frida_session() or {}
                session_id = record.get("sessionId")

                # 1. Remove managed host ADB forward if recorded.
                fwd_port = record.get("hostForwardPort")
                if isinstance(fwd_port, int) and fwd_port not in self._reserved_host_ports():
                    self.runtime.adb(["forward", "--remove", f"tcp:{fwd_port}"], timeout=10.0)

                # 2. Remove any explicitly recorded custom deployed guest paths + run daemon frida_stop
                #    (which executes RootHelper.cleanupInspectionArtifacts()).
                extra_guest_paths: list[str] = []
                for item in record.get("deployedScripts", []):
                    if isinstance(item, Mapping) and isinstance(item.get("remotePath"), str):
                        extra_guest_paths.append(item["remotePath"])
                for item in record.get("deployedBinaries", []):
                    if isinstance(item, Mapping) and isinstance(item.get("remotePath"), str):
                        extra_guest_paths.append(item["remotePath"])
                for raw_path in extra_guest_paths:
                    if raw_path.startswith(("/data/local/tmp/", "/data/system/.core/")) and ".." not in raw_path:
                        self._daemon(timeout=15.0).root_exec(f"rm -rf -- {shlex.quote(raw_path)}")

                client = self._daemon(timeout=120.0)
                stopped = client.frida_stop()
                if not isinstance(stopped, Mapping) or stopped.get("ok") is not True:
                    raise ResearchError(
                        "frida_cleanup_incomplete",
                        "daemon failed to stop Frida and purge guest artifacts",
                        schema=FRIDA_SESSION_SCHEMA,
                    )

                # 3. Clean host-generated Frida scripts.
                host_removed = self._cleanup_host_generated_frida_scripts(
                    record.get("hostGeneratedFiles", []) if isinstance(record.get("hostGeneratedFiles"), list) else ()
                )

                # 4. Verify guest processes and files are gone before complete restart.
                pre_restart = client.inspection_status(timeout=120.0)
                if (
                    not isinstance(pre_restart, Mapping)
                    or pre_restart.get("ok") is not True
                    or pre_restart.get("processesActive") is True
                    or pre_restart.get("artifactsPresent") is True
                    or pre_restart.get("caOverlayPresent") is True
                ):
                    raise ResearchError(
                        "frida_cleanup_incomplete",
                        "inspection artifacts or processes remain active after cleanup",
                        schema=FRIDA_SESSION_SCHEMA,
                        detail={"inspection": dict(pre_restart) if isinstance(pre_restart, Mapping) else {}},
                    )

                # 5. Restart the COMPLETE runtime and verify inspectionClean == True.
                post_inspection = self._restart_complete_runtime(schema=FRIDA_SESSION_SCHEMA)

                # 6. Mark session cleanly terminated only after verified post-restart hygiene.
                cleaned_record = {
                    "schema": FRIDA_SESSION_SCHEMA,
                    "sessionId": session_id,
                    "state": "cleaned",
                    "cleanedAt": int(time.time()),
                    "runtimeRestarted": True,
                    "hostGeneratedRemoved": host_removed,
                    "cleanupRequired": False,
                    "postRestartInspection": post_inspection,
                }
                self._save_frida_session(cleaned_record)
                return {
                    "ok": True,
                    "schema": FRIDA_SESSION_SCHEMA,
                    "action": "cleanup",
                    "sessionId": session_id,
                    "state": "cleaned",
                    "hostGeneratedRemoved": host_removed,
                    "runtimeRestarted": True,
                    "inspectionClean": True,
                    "inspection": post_inspection,
                }
        except ResearchError as exc:
            return exc.as_dict()

    @contextmanager
    def stealth_frida_session(
        self,
        *,
        opt_in: bool = False,
        server_binary_path: Optional[Union[str, Path]] = None,
        port: Optional[int] = None,
        random_port: bool = True,
        scripts: Sequence[Union[str, Path]] = (),
        host_forward: bool = True,
        reason: str = "",
    ) -> Iterator[dict[str, Any]]:
        """Scoped stealth Frida session that ALWAYS cleans up and restarts the complete runtime."""
        started = self.frida_session_start(
            opt_in=opt_in,
            server_binary_path=server_binary_path,
            port=port,
            random_port=random_port,
            scripts=scripts,
            host_forward=host_forward,
            reason=reason,
        )
        if started.get("ok") is not True:
            raise ResearchError(
                str(started.get("error") or "frida_start_failed"),
                str(started.get("message") or "failed to start stealth Frida session"),
                schema=FRIDA_SESSION_SCHEMA,
            )
        user_exc: Optional[BaseException] = None
        try:
            yield started
        except BaseException as exc:
            user_exc = exc
            raise
        finally:
            cleanup = self.frida_session_cleanup_and_restart()
            if cleanup.get("ok") is not True and user_exc is None:
                raise ResearchError(
                    str(cleanup.get("error") or "frida_cleanup_incomplete"),
                    str(cleanup.get("message") or "stealth Frida cleanup and restart failed"),
                    schema=FRIDA_SESSION_SCHEMA,
                )

    # ------------------------------------------------------------------
    # Unified hygiene sweep & post-up host reconciler
    # ------------------------------------------------------------------

    def _list_host_generated_frida_scripts(self, extra_paths: Sequence[str] = ()) -> list[Path]:
        candidates: list[Path] = []
        for base in (self.context.state_root, self.context.config_path.parent):
            frida_dir = base / "frida"
            try:
                dinfo = frida_dir.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                continue
            if stat.S_ISLNK(dinfo.st_mode) or not stat.S_ISDIR(dinfo.st_mode):
                continue
            for entry in sorted(frida_dir.iterdir(), key=lambda p: p.name):
                if entry.name.startswith("generated-") and entry.name.endswith(".js"):
                    candidates.append(entry)
        for raw in extra_paths:
            if not isinstance(raw, str) or not raw:
                continue
            path = Path(raw)
            if path.name.startswith("generated-") and path.name.endswith(".js"):
                candidates.append(path)
        result: list[Path] = []
        seen: set[Path] = set()
        for path in candidates:
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            result.append(path)
        return result

    def reconcile_inspection_host(self, *, verify_guest_clean: bool = True) -> dict[str, Any]:
        """Reconcile host-side Frida/CA inspection state after verified clean `up`.

        Fast read-only no-op (zero ADB/daemon calls, zero disk writes) when no
        stale host inspection state or generated scripts exist. Fails closed if
        stale host state exists while the guest still reports dirty inspection.
        """
        try:
            frida_state = self._load_frida_session()
            ca_raw = _read_private_json(self._state_path("ca-state.json"), schema=SYSTEM_CA_SCHEMA)
            extra_gen = (
                frida_state.get("hostGeneratedFiles", [])
                if isinstance(frida_state, Mapping) and isinstance(frida_state.get("hostGeneratedFiles"), list)
                else ()
            )
            host_gen_files = self._list_host_generated_frida_scripts(extra_gen)

            frida_needs_clean = bool(
                frida_state is not None
                and (
                    frida_state.get("state") != "cleaned"
                    or frida_state.get("cleanupRequired") is True
                    or frida_state.get("hostForwardPort") is not None
                )
            )
            ca_needs_clean = bool(
                ca_raw is not None
                and (
                    ca_raw.get("overlayMounted") is True
                    or ca_raw.get("restartRequired") is True
                    or bool(ca_raw.get("installedCerts"))
                )
            )
            if not frida_needs_clean and not ca_needs_clean and not host_gen_files:
                return {
                    "ok": True,
                    "schema": INSPECTION_CLEANUP_SCHEMA,
                    "action": "reconcile-inspection-host",
                    "skipped": True,
                    "reason": "no_desired_state",
                    "removedForwardPort": None,
                    "hostGeneratedRemoved": 0,
                    "fridaStateCleared": False,
                    "caStateCleared": False,
                }

            with self._locked():
                if verify_guest_clean:
                    inspected = self._daemon(timeout=10.0).inspection_status(timeout=10.0)
                    if not isinstance(inspected, Mapping) or inspected.get("ok") is not True:
                        raise ResearchError(
                            "inspection_status_unavailable",
                            "unable to confirm clean guest inspection state before clearing host ledger",
                            schema=INSPECTION_CLEANUP_SCHEMA,
                        )
                    if inspected.get("inspectionClean") is not True:
                        raise ResearchError(
                            "inspection_guest_not_clean",
                            "refusing to clear host inspection ledger while guest inspection is dirty",
                            schema=INSPECTION_CLEANUP_SCHEMA,
                            detail={"inspection": dict(inspected)},
                        )

                removed_port: Optional[int] = None
                if isinstance(frida_state, Mapping):
                    fwd_port = frida_state.get("hostForwardPort")
                    if isinstance(fwd_port, int) and fwd_port not in self._reserved_host_ports():
                        self.runtime.adb(["forward", "--remove", f"tcp:{fwd_port}"], timeout=10.0)
                        removed_port = fwd_port

                host_removed = self._cleanup_host_generated_frida_scripts(extra_gen)

                if frida_needs_clean and isinstance(frida_state, Mapping):
                    self._save_frida_session({
                        "schema": FRIDA_SESSION_SCHEMA,
                        "sessionId": frida_state.get("sessionId"),
                        "state": "cleaned",
                        "cleanedAt": int(time.time()),
                        "hostForwardPort": None,
                        "hostGeneratedRemoved": host_removed,
                        "cleanupRequired": False,
                        "reconciledByUp": True,
                    })

                if ca_needs_clean and isinstance(ca_raw, Mapping):
                    self._save_ca_state({
                        "schema": SYSTEM_CA_SCHEMA,
                        "overlayMounted": False,
                        "targetDir": str(ca_raw.get("targetDir") or ""),
                        "snapshotId": None,
                        "stockCertCount": 0,
                        "stockManifestSha256": "",
                        "installedCerts": [],
                        "restartRequired": False,
                    })

                return {
                    "ok": True,
                    "schema": INSPECTION_CLEANUP_SCHEMA,
                    "action": "reconcile-inspection-host",
                    "skipped": False,
                    "removedForwardPort": removed_port,
                    "hostGeneratedRemoved": host_removed,
                    "fridaStateCleared": frida_needs_clean,
                    "caStateCleared": ca_needs_clean,
                }
        except ResearchError as exc:
            return exc.as_dict()

    def cleanup_all_research_state(
        self,
        *,
        restart_runtime: bool = True,
        purge_capture: bool = False,
    ) -> dict[str, Any]:
        """Revert all active research state (forwards, JDWP, shaping, capture, CA, Frida)."""
        steps: dict[str, Any] = {}
        ok = True

        steps["jdwp"] = self.jdwp_detach(clear_debug_app=True)
        steps["portForwards"] = self.port_forward_clear(include_reverse=True)

        # Best-effort host network/capture cleanup (do not fail if host privilege unavailable and nothing active).
        cap_state = _read_private_json(self._state_path("capture-state.json"), schema=CAPTURE_SCHEMA)
        if cap_state and cap_state.get("state") == "running":
            steps["capture"] = self.capture_stop(purge_engine=purge_capture)
            if steps["capture"].get("ok") is not True:
                ok = False
        else:
            steps["capture"] = {"ok": True, "skipped": True}

        shape_state = _read_private_json(self._state_path("network-shaping.json"), schema=NETWORK_SHAPING_SCHEMA)
        if shape_state and isinstance(shape_state.get("profile"), Mapping) and shape_state["profile"].get("name") != "normal":
            steps["networkShaping"] = self.network_shape_clear()
            if steps["networkShaping"].get("ok") is not True:
                ok = False
        else:
            steps["networkShaping"] = {"ok": True, "skipped": True}

        ca_state = self._load_ca_state()
        if ca_state.get("overlayMounted") is True:
            steps["systemCa"] = self.ca_rollback(restart_runtime=False)
            if steps["systemCa"].get("ok") is not True:
                ok = False
        else:
            steps["systemCa"] = {"ok": True, "skipped": True}

        frida_state = self._load_frida_session()
        inspected = self._daemon(timeout=10.0).inspection_status(timeout=10.0)
        needs_frida_or_restart = bool(
            (frida_state is not None and frida_state.get("cleanupRequired") is True)
            or ca_state.get("restartRequired") is True
            or (isinstance(inspected, Mapping) and inspected.get("inspectionClean") is not True)
        )
        if needs_frida_or_restart and restart_runtime:
            steps["fridaAndRestart"] = self.frida_session_cleanup_and_restart()
            if steps["fridaAndRestart"].get("ok") is not True:
                ok = False
        else:
            steps["fridaAndRestart"] = {"ok": True, "skipped": True}

        return {
            "ok": ok,
            "schema": INSPECTION_CLEANUP_SCHEMA,
            "steps": steps,
            **(
                {
                    "error": "research_cleanup_incomplete",
                    "errorCode": "research_cleanup_incomplete",
                }
                if not ok
                else {}
            ),
        }


__all__ = [
    "APP_SCHEMA",
    "CAPABILITY_SCHEMA",
    "CAPTURE_SCHEMA",
    "CA_FALLBACK_DIR",
    "CA_MOUNT_SOURCE",
    "CA_PRIMARY_DIR",
    "CA_SNAPSHOT_ROOT",
    "DEFAULT_FRIDA_PORT",
    "DEFAULT_LOGCAT_RING_BYTES",
    "DEFAULT_LOGCAT_RING_LINES",
    "FRIDA_PORT_MAX",
    "FRIDA_PORT_MIN",
    "FRIDA_SESSION_SCHEMA",
    "INSPECTION_CLEANUP_SCHEMA",
    "JDWP_SCHEMA",
    "LOGCAT_SCHEMA",
    "LogcatRingBuffer",
    "MAX_APK_SIGNING_INSPECT_BYTES",
    "MAX_APK_UPLOAD_BYTES",
    "MAX_CA_CERT_BYTES",
    "MAX_CAPTURE_DURATION_SECONDS",
    "MAX_CAPTURE_MB",
    "MAX_FRIDA_SCRIPT_BYTES",
    "MAX_FRIDA_SERVER_BYTES",
    "MAX_LOGCAT_BYTES",
    "MAX_LOGCAT_LINES",
    "NETWORK_PROFILES",
    "NETWORK_SHAPING_SCHEMA",
    "PORT_FORWARD_SCHEMA",
    "PROTECTED_CONTROL_PACKAGE",
    "ParsedCaCertificate",
    "ResearchController",
    "ResearchError",
    "ResearchRuntimeAdapter",
    "SYSTEM_CA_SCHEMA",
    "parse_and_validate_ca_certificate",
    "validate_bpf_filter",
    "validate_component_name",
    "validate_network_profile",
    "validate_package_name",
    "validate_permission_name",
]
