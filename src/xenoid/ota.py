from __future__ import annotations

import argparse
import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import sys
import tarfile
from types import MappingProxyType
from typing import Any, Optional

from .sensitive import SensitiveByteScanner
from .util import validate_release_version

OTA_MANIFEST_SCHEMA = "dev.xenoid.ota-manifest/v1"
OTA_APPLY_PLAN_SCHEMA = "dev.xenoid.ota-apply-plan/v1"
DEFAULT_OTA_CHANNEL = "stable"
DEFAULT_MIN_RUNTIME_SCHEMA = 1
MAX_RUNTIME_SCHEMA = 1000
MAX_OTA_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_OTA_MANIFEST_BYTES = 256 * 1024
MAX_OTA_TARGET_BYTES = 256 * 1024 * 1024
MAX_OTA_MEMBERS = 64

OTA_PUBKEY_ENV = "XENOID_OTA_PUBKEY"
OTA_SIGNING_KEY_ENV = "XENOID_OTA_SIGNING_KEY"
OTA_SIGNING_KEY_FILE_ENV = "XENOID_OTA_SIGNING_KEY_FILE"

_CHANNEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MODE_RE = re.compile(r"^0[0-7]{3}$")
_CREATED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_TXN_ID_RE = re.compile(r"^[0-9a-f]{16,32}$")
_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "version",
        "channel",
        "minRuntimeSchema",
        "createdAt",
        "targets",
        "apply",
        "ed25519Signature",
    }
)
_REQUIRED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "version",
        "channel",
        "minRuntimeSchema",
        "createdAt",
        "targets",
        "apply",
    }
)
_TARGET_KEYS_WITH_REMOTE = frozenset({"path", "remotePath", "sha256", "size", "mode"})
_TARGET_KEYS_NO_REMOTE = frozenset({"path", "sha256", "size", "mode"})

_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")

# RFC 8032 Section 5.1 Edwards25519 curve constants.
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_D2 = (2 * _ED_D) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX2 = ((_ED_BY * _ED_BY - 1) * pow(_ED_D * _ED_BY * _ED_BY + 1, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = pow(_ED_BX2, (_ED_P + 3) // 8, _ED_P)
if (_ED_BX * _ED_BX - _ED_BX2) % _ED_P != 0:
    _ED_BX = (_ED_BX * _ED_I) % _ED_P
if _ED_BX % 2 != 0:
    _ED_BX = _ED_P - _ED_BX
_ED_NEUTRAL = (0, 1, 1, 0)
_ED_BASE = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


class OtaVerificationError(ValueError):
    """Fail-closed OTA manifest, archive, or signature verification error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class OtaTargetSpec:
    name: str
    artifact_path: str
    payload_path: str
    remote_path: Optional[str]
    mode: int
    restart_hint: Optional[str] = None

    @property
    def mode_str(self) -> str:
        return f"0{self.mode:03o}"


OTA_TARGET_ORDER: tuple[str, ...] = (
    "daemon",
    "rootd",
    "shimArm64",
    "input",
    "hide",
    "profile",
    "netctl",
)

OTA_TARGET_SPECS: Mapping[str, OtaTargetSpec] = MappingProxyType(
    {
        "daemon": OtaTargetSpec(
            name="daemon",
            artifact_path="daemon/app/build/outputs/apk/debug/app-debug.apk",
            payload_path="payload/xenoid-daemon.apk",
            remote_path=None,
            mode=0o644,
            restart_hint="daemon",
        ),
        "rootd": OtaTargetSpec(
            name="rootd",
            artifact_path="native/xenoid-rootd/xenoid-rootd-arm64",
            payload_path="payload/xenoid-rootd-arm64",
            remote_path="/data/local/tmp/xenoid-rootd",
            mode=0o755,
            restart_hint="rootd",
        ),
        "shimArm64": OtaTargetSpec(
            name="shimArm64",
            artifact_path="native/xenoid-shim/libxenoid_shim-arm64.so",
            payload_path="payload/libxenoid_shim-arm64.so",
            remote_path="/data/local/tmp/libxenoid_shim-arm64.so",
            mode=0o644,
        ),
        "input": OtaTargetSpec(
            name="input",
            artifact_path="native/xenoid-input/xenoid-input",
            payload_path="payload/xenoid-input",
            remote_path="/data/local/tmp/xenoid-input",
            mode=0o755,
        ),
        "hide": OtaTargetSpec(
            name="hide",
            artifact_path="native/xenoid-hide/xenoid-hide",
            payload_path="payload/xenoid-hide-helper",
            remote_path="/data/local/tmp/xenoid-hide-helper",
            mode=0o755,
        ),
        "profile": OtaTargetSpec(
            name="profile",
            artifact_path="native/xenoid-profile/xenoid-profile",
            payload_path="payload/xenoid-profile-helper",
            remote_path="/data/local/tmp/xenoid-profile-helper",
            mode=0o755,
        ),
        "netctl": OtaTargetSpec(
            name="netctl",
            artifact_path="native/xenoid-netctl/xenoid-netctl",
            payload_path="payload/xenoid-netctl",
            remote_path="/data/local/tmp/xenoid-netctl",
            mode=0o755,
        ),
    }
)


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * _ED_D2 % _ED_P) * t2 % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalar_mult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _ED_NEUTRAL
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return acc


def _ed_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED_P == 0 and (y1 * z2 - y2 * z1) % _ED_P == 0


def _ed_encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * z_inv) % _ED_P
    ay = (y * z_inv) % _ED_P
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def _ed_decode_point(encoded: bytes) -> Optional[tuple[int, int, int, int]]:
    if len(encoded) != 32:
        return None
    raw = int.from_bytes(encoded, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v % _ED_P) * v % _ED_P
    v7 = (v3 * v3 % _ED_P) * v % _ED_P
    x = (u * v3 % _ED_P) * pow((u * v7) % _ED_P, (_ED_P - 5) // 8, _ED_P) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 != u:
        if vx2 == (-u) % _ED_P:
            x = (x * _ED_I) % _ED_P
        else:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def _ed_expand_seed(seed: bytes) -> tuple[int, bytes, bytes]:
    if len(seed) != 32:
        raise OtaVerificationError("ota_signing_key_invalid", "Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    clamped = bytearray(digest[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    scalar = int.from_bytes(clamped, "little")
    prefix = digest[32:]
    pubkey = _ed_encode_point(_ed_scalar_mult(scalar, _ED_BASE))
    return scalar, prefix, pubkey


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    _, _, pubkey = _ed_expand_seed(seed)
    return pubkey


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Create a deterministic 64-byte RFC 8032 Ed25519 signature."""
    scalar, prefix, pubkey = _ed_expand_seed(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalar_mult(r, _ED_BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pubkey + message).digest(), "little") % _ED_L
    s = (r + k * scalar) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature with strict canonical checks."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    pub_bytes = bytes(public_key)
    sig_bytes = bytes(signature)
    point_a = _ed_decode_point(pub_bytes)
    if point_a is None:
        return False
    # Reject small-order public keys (order dividing cofactor 8).
    if _ed_point_equal(_ed_scalar_mult(8, point_a), _ED_NEUTRAL):
        return False
    point_r = _ed_decode_point(sig_bytes[:32])
    if point_r is None:
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + message).digest(), "little") % _ED_L
    lhs = _ed_scalar_mult(s, _ED_BASE)
    rhs = _ed_point_add(point_r, _ed_scalar_mult(k, point_a))
    return _ed_point_equal(lhs, rhs)


def _decode_pem_or_base64(raw: str, error_code: str) -> bytes:
    text = raw.strip()
    if not text:
        raise OtaVerificationError(error_code, "key material is empty")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[0].startswith("-----BEGIN "):
        if len(lines) < 3 or not lines[-1].startswith("-----END "):
            raise OtaVerificationError(error_code, "malformed PEM envelope")
        body = "".join(lines[1:-1])
    else:
        body = "".join(lines)
    if not body:
        raise OtaVerificationError(error_code, "encoded key body is empty")
    if len(body) % 4 != 0:
        body = body + ("=" * (4 - (len(body) % 4)))
    try:
        return base64.b64decode(body.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise OtaVerificationError(error_code, "invalid base64 key encoding") from exc


def parse_ed25519_public_key(raw: str | bytes) -> bytes:
    """Parse raw 32-byte, SPKI DER, base64, or PEM Ed25519 public key into 32 bytes."""
    if isinstance(raw, (bytes, bytearray)):
        decoded = bytes(raw)
        if len(decoded) not in (32, 44):
            try:
                decoded = _decode_pem_or_base64(decoded.decode("ascii"), "ota_pubkey_invalid")
            except UnicodeDecodeError as exc:
                raise OtaVerificationError("ota_pubkey_invalid", "invalid public key bytes") from exc
    elif isinstance(raw, str):
        decoded = _decode_pem_or_base64(raw, "ota_pubkey_invalid")
    else:
        raise OtaVerificationError("ota_pubkey_invalid", "unsupported public key type")
    if len(decoded) == 44 and decoded.startswith(_ED25519_SPKI_PREFIX):
        decoded = decoded[12:]
    if len(decoded) != 32:
        raise OtaVerificationError("ota_pubkey_invalid", "Ed25519 public key must decode to 32 bytes")
    point = _ed_decode_point(decoded)
    if point is None or _ed_point_equal(_ed_scalar_mult(8, point), _ED_NEUTRAL):
        raise OtaVerificationError("ota_pubkey_invalid", "invalid Ed25519 public key point")
    return decoded


def parse_ed25519_signing_key(raw: str | bytes) -> bytes:
    """Parse raw 32-byte seed, 64-byte keypair, PKCS#8 DER, base64, or PEM into 32-byte seed."""
    if isinstance(raw, (bytes, bytearray)):
        decoded = bytes(raw)
        if len(decoded) not in (32, 48, 64):
            try:
                decoded = _decode_pem_or_base64(decoded.decode("ascii"), "ota_signing_key_invalid")
            except UnicodeDecodeError as exc:
                raise OtaVerificationError("ota_signing_key_invalid", "invalid signing key bytes") from exc
    elif isinstance(raw, str):
        decoded = _decode_pem_or_base64(raw, "ota_signing_key_invalid")
    else:
        raise OtaVerificationError("ota_signing_key_invalid", "unsupported signing key type")
    if len(decoded) == 48 and decoded.startswith(_ED25519_PKCS8_PREFIX):
        return decoded[16:]
    if len(decoded) == 64:
        seed = decoded[:32]
        expected_pub = decoded[32:]
        if ed25519_public_key_from_seed(seed) != expected_pub:
            raise OtaVerificationError("ota_signing_key_invalid", "64-byte keypair public key mismatch")
        return seed
    if len(decoded) == 32:
        return decoded
    raise OtaVerificationError("ota_signing_key_invalid", "Ed25519 signing key must decode to 32-byte seed")


def load_signing_key_from_env(env: Optional[Mapping[str, str]] = None) -> Optional[bytes]:
    """Load an optional Ed25519 signing seed from environment variables."""
    source_env = os.environ if env is None else env
    key_file = (source_env.get(OTA_SIGNING_KEY_FILE_ENV) or "").strip()
    inline = (source_env.get(OTA_SIGNING_KEY_ENV) or "").strip()
    if key_file and inline:
        raise OtaVerificationError(
            "ota_signing_key_invalid",
            f"set at most one of {OTA_SIGNING_KEY_ENV} or {OTA_SIGNING_KEY_FILE_ENV}",
        )
    if key_file:
        path = Path(key_file)
        try:
            info = path.lstat()
        except OSError as exc:
            raise OtaVerificationError("ota_signing_key_invalid", "signing key file unavailable") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 16384:
            raise OtaVerificationError("ota_signing_key_invalid", "signing key file must be a small regular file")
        return parse_ed25519_signing_key(path.read_bytes())
    if not inline:
        return None
    if inline.startswith(("/", "./", "../")):
        path = Path(inline)
        try:
            info = path.lstat()
        except OSError as exc:
            raise OtaVerificationError("ota_signing_key_invalid", "signing key file unavailable") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 16384:
            raise OtaVerificationError("ota_signing_key_invalid", "signing key file must be a small regular file")
        return parse_ed25519_signing_key(path.read_bytes())
    return parse_ed25519_signing_key(inline)


def validate_ota_channel(channel: Any) -> str:
    if not isinstance(channel, str) or _CHANNEL_RE.fullmatch(channel) is None:
        raise OtaVerificationError("ota_manifest_invalid", "invalid OTA channel")
    return channel


def _validate_created_at(value: Any) -> str:
    if not isinstance(value, str) or _CREATED_AT_RE.fullmatch(value) is None:
        raise OtaVerificationError("ota_manifest_invalid", "invalid createdAt timestamp")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise OtaVerificationError("ota_manifest_invalid", "invalid createdAt calendar value") from exc
    return value


def _strict_int(value: Any, *, minimum: int, maximum: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OtaVerificationError("ota_manifest_invalid", f"{field} must be an integer")
    if value < minimum or value > maximum:
        raise OtaVerificationError("ota_manifest_invalid", f"{field} out of range")
    return value


def _loads_strict_json_object(raw: bytes | str) -> dict[str, Any]:
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise OtaVerificationError("ota_manifest_invalid", f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OtaVerificationError("ota_manifest_invalid", "manifest JSON is malformed") from exc
    if not isinstance(parsed, dict):
        raise OtaVerificationError("ota_manifest_invalid", "manifest root must be a JSON object")
    return parsed


def canonical_manifest_bytes(manifest: Mapping[str, Any], *, include_signature: bool = True) -> bytes:
    """Serialize manifest to compact sorted-key UTF-8 JSON bytes (no trailing newline)."""
    payload = dict(manifest)
    if not include_signature:
        payload.pop("ed25519Signature", None)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonical_signing_bytes(manifest: Mapping[str, Any]) -> bytes:
    """Return the exact canonical JSON byte string covered by ed25519Signature."""
    return canonical_manifest_bytes(manifest, include_signature=False)


def _decode_signature_b64(raw_signature: Any) -> bytes:
    if not isinstance(raw_signature, str) or not raw_signature or raw_signature.strip() != raw_signature:
        raise OtaVerificationError("ota_signature_invalid", "ed25519Signature must be a base64 string")
    try:
        decoded = base64.b64decode(raw_signature.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise OtaVerificationError("ota_signature_invalid", "ed25519Signature is not valid base64") from exc
    if len(decoded) != 64:
        raise OtaVerificationError("ota_signature_invalid", "ed25519Signature must decode to 64 bytes")
    return decoded


def validate_ota_manifest(
    manifest: Mapping[str, Any],
    *,
    current_runtime_schema: Optional[int] = None,
    require_all_targets: bool = False,
) -> dict[str, Any]:
    """Validate and return a normalized copy of a dev.xenoid.ota-manifest/v1 object."""
    if not isinstance(manifest, Mapping):
        raise OtaVerificationError("ota_manifest_invalid", "manifest must be a mapping")
    keys = set(manifest.keys())
    unknown = keys - _TOP_LEVEL_KEYS
    if unknown:
        raise OtaVerificationError("ota_manifest_invalid", f"unknown manifest fields: {sorted(unknown)}")
    missing = _REQUIRED_TOP_LEVEL_KEYS - keys
    if missing:
        raise OtaVerificationError("ota_manifest_invalid", f"missing manifest fields: {sorted(missing)}")

    if manifest.get("schema") != OTA_MANIFEST_SCHEMA:
        raise OtaVerificationError("ota_manifest_invalid", f"unsupported schema: {manifest.get('schema')}")
    try:
        version = validate_release_version(manifest.get("version"))
    except ValueError as exc:
        raise OtaVerificationError("ota_manifest_invalid", "invalid manifest version") from exc
    channel = validate_ota_channel(manifest.get("channel"))
    min_runtime_schema = _strict_int(
        manifest.get("minRuntimeSchema"),
        minimum=1,
        maximum=MAX_RUNTIME_SCHEMA,
        field="minRuntimeSchema",
    )
    created_at = _validate_created_at(manifest.get("createdAt"))

    raw_targets = manifest.get("targets")
    if not isinstance(raw_targets, Mapping) or not raw_targets:
        raise OtaVerificationError("ota_manifest_invalid", "targets must be a non-empty object")
    normalized_targets: dict[str, dict[str, Any]] = {}
    for target_name, raw_entry in raw_targets.items():
        spec = OTA_TARGET_SPECS.get(target_name) if isinstance(target_name, str) else None
        if spec is None:
            raise OtaVerificationError("ota_manifest_invalid", f"unsupported target: {target_name}")
        if not isinstance(raw_entry, Mapping):
            raise OtaVerificationError("ota_manifest_invalid", f"target {target_name} must be an object")
        entry_keys = set(raw_entry.keys())
        if spec.remote_path is None:
            if entry_keys != _TARGET_KEYS_NO_REMOTE:
                raise OtaVerificationError("ota_manifest_invalid", f"invalid keys for target {target_name}")
        else:
            if entry_keys != _TARGET_KEYS_WITH_REMOTE:
                raise OtaVerificationError("ota_manifest_invalid", f"invalid keys for target {target_name}")
            if raw_entry.get("remotePath") != spec.remote_path:
                raise OtaVerificationError("ota_manifest_invalid", f"unexpected remotePath for target {target_name}")
        if raw_entry.get("path") != spec.payload_path:
            raise OtaVerificationError("ota_manifest_invalid", f"unexpected payload path for target {target_name}")
        sha256 = raw_entry.get("sha256")
        if not isinstance(sha256, str) or _SHA256_RE.fullmatch(sha256) is None:
            raise OtaVerificationError("ota_manifest_invalid", f"invalid sha256 for target {target_name}")
        size = _strict_int(
            raw_entry.get("size"),
            minimum=0,
            maximum=MAX_OTA_TARGET_BYTES,
            field=f"targets.{target_name}.size",
        )
        mode = raw_entry.get("mode")
        if not isinstance(mode, str) or _MODE_RE.fullmatch(mode) is None or mode != spec.mode_str:
            raise OtaVerificationError("ota_manifest_invalid", f"invalid mode for target {target_name}")
        normalized_entry: dict[str, Any] = {
            "mode": mode,
            "path": spec.payload_path,
            "sha256": sha256,
            "size": size,
        }
        if spec.remote_path is not None:
            normalized_entry["remotePath"] = spec.remote_path
        normalized_targets[target_name] = normalized_entry

    raw_apply = manifest.get("apply")
    if not isinstance(raw_apply, list) or not raw_apply:
        raise OtaVerificationError("ota_manifest_invalid", "apply must be a non-empty list")
    if any(not isinstance(item, str) for item in raw_apply):
        raise OtaVerificationError("ota_manifest_invalid", "apply entries must be strings")
    if len(raw_apply) != len(set(raw_apply)):
        raise OtaVerificationError("ota_manifest_invalid", "apply contains duplicate targets")
    if set(raw_apply) != set(normalized_targets.keys()):
        raise OtaVerificationError("ota_manifest_invalid", "apply must match targets exactly")

    if require_all_targets:
        if set(normalized_targets.keys()) != set(OTA_TARGET_ORDER) or tuple(raw_apply) != OTA_TARGET_ORDER:
            raise OtaVerificationError(
                "ota_manifest_invalid",
                "canonical OTA bundle must declare all live-deployable targets in canonical order",
            )

    if current_runtime_schema is not None:
        runtime_schema = _strict_int(
            current_runtime_schema,
            minimum=1,
            maximum=MAX_RUNTIME_SCHEMA,
            field="currentRuntimeSchema",
        )
        if min_runtime_schema > runtime_schema:
            raise OtaVerificationError(
                "ota_runtime_schema_incompatible",
                f"bundle requires runtime schema {min_runtime_schema}, host has {runtime_schema}",
            )

    normalized: dict[str, Any] = {
        "apply": list(raw_apply),
        "channel": channel,
        "createdAt": created_at,
        "minRuntimeSchema": min_runtime_schema,
        "schema": OTA_MANIFEST_SCHEMA,
        "targets": {name: normalized_targets[name] for name in sorted(normalized_targets)},
        "version": version,
    }
    if "ed25519Signature" in manifest:
        _decode_signature_b64(manifest["ed25519Signature"])
        normalized["ed25519Signature"] = str(manifest["ed25519Signature"])
    return normalized


def sign_ota_manifest(manifest: Mapping[str, Any], signing_key: str | bytes) -> dict[str, Any]:
    """Validate an OTA manifest and return a copy signed with Ed25519."""
    normalized = validate_ota_manifest(manifest)
    normalized.pop("ed25519Signature", None)
    seed = parse_ed25519_signing_key(signing_key)
    signature = ed25519_sign(seed, canonical_signing_bytes(normalized))
    normalized["ed25519Signature"] = base64.b64encode(signature).decode("ascii")
    return normalized


def verify_ota_manifest_signature(manifest: Mapping[str, Any], pubkey: str | bytes) -> bool:
    """Verify ed25519Signature on a validated OTA manifest against an Ed25519 public key."""
    pub32 = parse_ed25519_public_key(pubkey)
    if "ed25519Signature" not in manifest:
        return False
    try:
        sig = _decode_signature_b64(manifest["ed25519Signature"])
    except OtaVerificationError:
        return False
    return ed25519_verify(pub32, canonical_signing_bytes(manifest), sig)


def _split_version_segment(segment: str) -> tuple[int, Any]:
    if segment.isdigit():
        return (0, int(segment, 10))
    return (1, segment)


def compare_versions(left: str, right: str) -> int:
    """SemVer-aware comparison for Xenoid release/OTA version strings (-1, 0, 1)."""
    if left == right:
        return 0
    left_core, _, left_pre = left.partition("-")
    right_core, _, right_pre = right.partition("-")
    left_parts = [_split_version_segment(part) for part in left_core.split(".")]
    right_parts = [_split_version_segment(part) for part in right_core.split(".")]

    # Pad trailing zero segments only when both cores are purely numeric.
    if all(tag == 0 for tag, _ in left_parts) and all(tag == 0 for tag, _ in right_parts):
        max_len = max(len(left_parts), len(right_parts))
        left_parts.extend([(0, 0)] * (max_len - len(left_parts)))
        right_parts.extend([(0, 0)] * (max_len - len(right_parts)))

    if left_parts != right_parts:
        return -1 if left_parts < right_parts else 1

    if not left_pre and not right_pre:
        return 0
    if not left_pre:
        return 1
    if not right_pre:
        return -1

    left_pre_parts = [_split_version_segment(part) for part in left_pre.split(".")]
    right_pre_parts = [_split_version_segment(part) for part in right_pre.split(".")]
    if left_pre_parts != right_pre_parts:
        return -1 if left_pre_parts < right_pre_parts else 1
    return 0


def is_update_available(current_version: str, candidate_version: str) -> bool:
    return compare_versions(current_version, candidate_version) < 0


def _sha256_regular_file(path: Path) -> tuple[str, int]:
    try:
        info = path.lstat()
    except OSError as exc:
        raise OtaVerificationError("ota_payload_missing", f"payload file missing: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise OtaVerificationError("ota_payload_missing", f"payload must be a regular file: {path}")
    if info.st_size > MAX_OTA_TARGET_BYTES:
        raise OtaVerificationError("ota_payload_size_mismatch", f"payload exceeds size limit: {path}")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), total


def create_ota_manifest(
    staging_root: str | Path,
    *,
    version: str,
    channel: str = DEFAULT_OTA_CHANNEL,
    min_runtime_schema: int = DEFAULT_MIN_RUNTIME_SCHEMA,
    created_at: Optional[str] = None,
    source_date_epoch: Optional[int] = None,
    target_names: Optional[Sequence[str]] = None,
    signing_key: Optional[str | bytes] = None,
) -> dict[str, Any]:
    """Build a canonical dev.xenoid.ota-manifest/v1 from staged payload files."""
    try:
        normalized_version = validate_release_version(version)
    except ValueError as exc:
        raise OtaVerificationError("release_version_invalid", "invalid OTA version") from exc
    normalized_channel = validate_ota_channel(channel)
    normalized_min_schema = _strict_int(
        min_runtime_schema,
        minimum=1,
        maximum=MAX_RUNTIME_SCHEMA,
        field="minRuntimeSchema",
    )
    if created_at is not None:
        timestamp = _validate_created_at(created_at)
    else:
        if source_date_epoch is None:
            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            if isinstance(source_date_epoch, bool) or not isinstance(source_date_epoch, int) or source_date_epoch < 0:
                raise OtaVerificationError("ota_manifest_invalid", "source_date_epoch must be a non-negative integer")
            timestamp = datetime.fromtimestamp(source_date_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ordered_targets = list(OTA_TARGET_ORDER if target_names is None else target_names)
    if not ordered_targets or len(ordered_targets) != len(set(ordered_targets)):
        raise OtaVerificationError("ota_manifest_invalid", "target_names must be non-empty and unique")
    root = Path(staging_root)
    targets: dict[str, dict[str, Any]] = {}
    for name in ordered_targets:
        spec = OTA_TARGET_SPECS.get(name)
        if spec is None:
            raise OtaVerificationError("ota_manifest_invalid", f"unsupported target: {name}")
        payload_file = root / spec.payload_path
        sha256, size = _sha256_regular_file(payload_file)
        entry: dict[str, Any] = {
            "mode": spec.mode_str,
            "path": spec.payload_path,
            "sha256": sha256,
            "size": size,
        }
        if spec.remote_path is not None:
            entry["remotePath"] = spec.remote_path
        targets[name] = entry

    manifest: dict[str, Any] = {
        "apply": ordered_targets,
        "channel": normalized_channel,
        "createdAt": timestamp,
        "minRuntimeSchema": normalized_min_schema,
        "schema": OTA_MANIFEST_SCHEMA,
        "targets": {name: targets[name] for name in sorted(targets)},
        "version": normalized_version,
    }
    manifest = validate_ota_manifest(manifest)
    if signing_key is not None:
        manifest = sign_ota_manifest(manifest, signing_key)
    return manifest


def _validate_tar_member_name(name: str) -> str:
    if not name or "\x00" in name or "\\" in name:
        raise OtaVerificationError("ota_archive_unsafe", f"unsafe tar member name: {name!r}")
    if name.startswith("/"):
        raise OtaVerificationError("ota_archive_unsafe", f"absolute tar member path: {name}")
    stripped = name.rstrip("/")
    if not stripped:
        raise OtaVerificationError("ota_archive_unsafe", f"empty tar member path: {name!r}")
    parts = stripped.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise OtaVerificationError("ota_archive_unsafe", f"unsafe tar path component in: {name}")
    posix = PurePosixPath(*parts).as_posix()
    if posix.startswith("/") or ".." in PurePosixPath(posix).parts:
        raise OtaVerificationError("ota_archive_unsafe", f"unsafe normalized tar path: {name}")
    return posix


def _inspect_archive_members(
    archive: tarfile.TarFile,
) -> tuple[str, dict[str, tarfile.TarInfo], dict[str, tarfile.TarInfo]]:
    raw_members = archive.getmembers()
    if not raw_members or len(raw_members) > MAX_OTA_MEMBERS:
        raise OtaVerificationError("ota_archive_unsafe", "OTA archive member count out of bounds")

    seen: set[str] = set()
    roots: set[str] = set()
    files: dict[str, tarfile.TarInfo] = {}
    dirs: dict[str, tarfile.TarInfo] = {}
    expanded_bytes = 0

    for member in raw_members:
        if member.issym() or member.islnk():
            raise OtaVerificationError("ota_archive_unsafe", f"link entry forbidden in OTA archive: {member.name}")
        if not (member.isdir() or member.isfile()):
            raise OtaVerificationError("ota_archive_unsafe", f"non-regular entry forbidden in OTA archive: {member.name}")
        normalized = _validate_tar_member_name(member.name)
        if normalized in seen:
            raise OtaVerificationError("ota_archive_unsafe", f"duplicate tar entry: {normalized}")
        seen.add(normalized)
        roots.add(normalized.split("/", 1)[0])
        if member.size < 0 or member.size > MAX_OTA_TARGET_BYTES:
            raise OtaVerificationError("ota_archive_unsafe", f"tar member size out of bounds: {normalized}")
        expanded_bytes += member.size
        if expanded_bytes > MAX_OTA_ARCHIVE_BYTES:
            raise OtaVerificationError("ota_archive_unsafe", "OTA archive expanded size exceeds limit")
        if member.isdir():
            dirs[normalized] = member
        else:
            files[normalized] = member

    if len(roots) != 1:
        raise OtaVerificationError("ota_archive_unsafe", "OTA archive must have exactly one top-level directory")
    root = next(iter(roots))
    if root not in dirs and not any(path.startswith(f"{root}/") for path in files):
        raise OtaVerificationError("ota_archive_unsafe", "OTA archive top-level root is invalid")
    return root, files, dirs


def _read_member_bounded(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    limit: int,
    check_sensitive: bool = False,
) -> tuple[bytes, str, int]:
    stream = archive.extractfile(member)
    if stream is None:
        raise OtaVerificationError("ota_archive_unsafe", f"unable to read tar member: {member.name}")
    digest = hashlib.sha256()
    scanner = SensitiveByteScanner() if check_sensitive else None
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise OtaVerificationError("ota_archive_unsafe", f"tar member exceeds size limit: {member.name}")
        digest.update(chunk)
        if scanner is not None:
            scanner.feed(chunk)
        chunks.append(chunk)
    if scanner is not None and scanner.findings:
        raise OtaVerificationError("ota_archive_unsafe", f"sensitive content detected in {member.name}")
    return b"".join(chunks), digest.hexdigest(), total


def _resolve_effective_pubkey(pubkey_b64: Optional[str]) -> Optional[bytes]:
    if pubkey_b64 is None:
        env_value = (os.environ.get(OTA_PUBKEY_ENV) or "").strip()
        if not env_value:
            return None
        return parse_ed25519_public_key(env_value)
    stripped = pubkey_b64.strip()
    if not stripped:
        return None
    return parse_ed25519_public_key(stripped)


def _hash_bundle_file(bundle: Path) -> tuple[str, int]:
    try:
        info = bundle.lstat()
    except FileNotFoundError as exc:
        raise OtaVerificationError("ota_bundle_not_found", f"OTA bundle not found: {bundle}") from exc
    except OSError as exc:
        raise OtaVerificationError("ota_bundle_invalid", f"unable to stat OTA bundle: {bundle}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise OtaVerificationError("ota_bundle_invalid", "OTA bundle must be a regular non-symlink file")
    if info.st_size <= 0 or info.st_size > MAX_OTA_ARCHIVE_BYTES:
        raise OtaVerificationError("ota_bundle_invalid", "OTA bundle file size out of bounds")
    digest = hashlib.sha256()
    total = 0
    with bundle.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_OTA_ARCHIVE_BYTES:
                raise OtaVerificationError("ota_bundle_invalid", "OTA bundle grew past size limit")
            digest.update(chunk)
    return digest.hexdigest(), total


def verify_ota_bundle(
    bundle_path: str | Path,
    *,
    pubkey_b64: Optional[str] = None,
    require_signature: bool = False,
    current_runtime_schema: int = DEFAULT_MIN_RUNTIME_SCHEMA,
    require_all_targets: bool = False,
    check_sensitive: bool = False,
) -> dict[str, Any]:
    """Verify OTA tar.gz archive safety, manifest schema, payload digests, and optional Ed25519 signature."""
    bundle = Path(bundle_path)
    bundle_sha256, bundle_size = _hash_bundle_file(bundle)
    effective_pubkey = _resolve_effective_pubkey(pubkey_b64)

    try:
        with tarfile.open(bundle, mode="r:gz") as archive:
            root, files, _ = _inspect_archive_members(archive)
            manifest_member_name = f"{root}/manifest.json"
            manifest_member = files.get(manifest_member_name)
            if manifest_member is None:
                raise OtaVerificationError("ota_manifest_missing", "manifest.json missing from OTA bundle")
            if manifest_member.size > MAX_OTA_MANIFEST_BYTES:
                raise OtaVerificationError("ota_manifest_invalid", "manifest.json exceeds size limit")
            manifest_bytes, manifest_sha256, _ = _read_member_bounded(
                archive,
                manifest_member,
                limit=MAX_OTA_MANIFEST_BYTES,
                check_sensitive=check_sensitive,
            )
            raw_manifest = _loads_strict_json_object(manifest_bytes)
            manifest = validate_ota_manifest(
                raw_manifest,
                current_runtime_schema=current_runtime_schema,
                require_all_targets=require_all_targets,
            )

            signature_present = "ed25519Signature" in manifest
            signature_verified = False
            if effective_pubkey is not None or require_signature:
                if not signature_present:
                    raise OtaVerificationError("ota_signature_required", "OTA bundle is missing required ed25519Signature")
                if effective_pubkey is None:
                    raise OtaVerificationError("ota_pubkey_invalid", "Ed25519 public key is required to verify signature")
                sig_bytes = _decode_signature_b64(manifest["ed25519Signature"])
                if not ed25519_verify(effective_pubkey, canonical_signing_bytes(manifest), sig_bytes):
                    raise OtaVerificationError("ota_signature_invalid", "Ed25519 manifest signature verification failed")
                signature_verified = True

            expected_files = {manifest_member_name}
            for entry in manifest["targets"].values():
                expected_files.add(f"{root}/{entry['path']}")
            if set(files.keys()) != expected_files:
                extra = sorted(set(files.keys()) - expected_files)
                missing = sorted(expected_files - set(files.keys()))
                if missing:
                    raise OtaVerificationError("ota_payload_missing", f"missing declared payload(s): {missing}")
                raise OtaVerificationError("ota_archive_unsafe", f"unexpected extra files in OTA bundle: {extra}")

            target_summaries: dict[str, dict[str, Any]] = {}
            for name in manifest["apply"]:
                entry = manifest["targets"][name]
                member_name = f"{root}/{entry['path']}"
                member = files[member_name]
                expected_mode = int(entry["mode"], 8)
                expected_exec = bool(expected_mode & 0o111)
                actual_exec = bool(member.mode & 0o111)
                if actual_exec != expected_exec:
                    raise OtaVerificationError(
                        "ota_archive_unsafe",
                        f"tar mode mismatch for target {name}: expected {entry['mode']}",
                    )
                stream = archive.extractfile(member)
                if stream is None:
                    raise OtaVerificationError("ota_payload_missing", f"cannot read target {name}")
                digest = hashlib.sha256()
                scanner = SensitiveByteScanner() if check_sensitive else None
                actual_size = 0
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    actual_size += len(chunk)
                    if actual_size > MAX_OTA_TARGET_BYTES:
                        raise OtaVerificationError("ota_payload_size_mismatch", f"target {name} exceeds max size")
                    digest.update(chunk)
                    if scanner is not None:
                        scanner.feed(chunk)
                if scanner is not None and scanner.findings:
                    raise OtaVerificationError("ota_archive_unsafe", f"sensitive content detected in target {name}")
                if actual_size != entry["size"]:
                    raise OtaVerificationError(
                        "ota_payload_size_mismatch",
                        f"target {name} size mismatch: expected {entry['size']}, got {actual_size}",
                    )
                actual_sha256 = digest.hexdigest()
                if actual_sha256 != entry["sha256"]:
                    raise OtaVerificationError(
                        "ota_payload_digest_mismatch",
                        f"target {name} sha256 mismatch",
                    )
                target_summaries[name] = dict(entry)
    except OtaVerificationError:
        raise
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise OtaVerificationError("ota_bundle_invalid", f"failed to read OTA archive: {exc}") from exc

    return {
        "ok": True,
        "schema": OTA_MANIFEST_SCHEMA,
        "bundle": str(bundle.resolve()),
        "bundleSha256": bundle_sha256,
        "bundleSize": bundle_size,
        "root": root,
        "manifest": manifest,
        "manifestSha256": manifest_sha256,
        "version": manifest["version"],
        "channel": manifest["channel"],
        "minRuntimeSchema": manifest["minRuntimeSchema"],
        "signaturePresent": signature_present,
        "signatureVerified": signature_verified,
        "targets": target_summaries,
    }


def extract_verified_bundle(
    bundle_path: str | Path,
    destination: str | Path,
    *,
    pubkey_b64: Optional[str] = None,
    require_signature: bool = False,
    current_runtime_schema: int = DEFAULT_MIN_RUNTIME_SCHEMA,
    require_all_targets: bool = False,
    check_sensitive: bool = False,
) -> dict[str, Any]:
    """Verify an OTA bundle and safely extract only declared manifest and payload files."""
    verification = verify_ota_bundle(
        bundle_path,
        pubkey_b64=pubkey_b64,
        require_signature=require_signature,
        current_runtime_schema=current_runtime_schema,
        require_all_targets=require_all_targets,
        check_sensitive=check_sensitive,
    )
    dest_dir = Path(destination)
    if dest_dir.exists():
        info = dest_dir.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise OtaVerificationError("ota_archive_unsafe", "extraction destination must be a non-symlink directory")
    else:
        dest_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    root_name = verification["root"]
    extract_root = (resolved_dest / root_name).resolve()
    if resolved_dest not in extract_root.parents:
        raise OtaVerificationError("ota_archive_unsafe", "invalid extraction root")
    extract_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    payload_dir = extract_root / "payload"
    payload_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    manifest = verification["manifest"]
    extracted_targets: dict[str, str] = {}
    bundle = Path(bundle_path)
    with tarfile.open(bundle, mode="r:gz") as archive:
        _, files, _ = _inspect_archive_members(archive)
        manifest_member = files[f"{root_name}/manifest.json"]
        manifest_bytes, manifest_sha256, _ = _read_member_bounded(
            archive,
            manifest_member,
            limit=MAX_OTA_MANIFEST_BYTES,
        )
        if manifest_sha256 != verification["manifestSha256"]:
            raise OtaVerificationError("ota_bundle_invalid", "OTA bundle changed during extraction")
        manifest_out = extract_root / "manifest.json"
        manifest_out.write_bytes(manifest_bytes)
        manifest_out.chmod(0o600)

        for name in manifest["apply"]:
            entry = manifest["targets"][name]
            member = files[f"{root_name}/{entry['path']}"]
            out_path = (extract_root / entry["path"]).resolve()
            if extract_root not in out_path.parents:
                raise OtaVerificationError("ota_archive_unsafe", f"unsafe extraction target path for {name}")
            out_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            stream = archive.extractfile(member)
            if stream is None:
                raise OtaVerificationError("ota_payload_missing", f"cannot extract target {name}")
            digest = hashlib.sha256()
            written = 0
            fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                with os.fdopen(fd, "wb") as output_handle:
                    while True:
                        chunk = stream.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > entry["size"]:
                            raise OtaVerificationError("ota_payload_size_mismatch", f"size mismatch while extracting {name}")
                        digest.update(chunk)
                        output_handle.write(chunk)
                    output_handle.flush()
            except Exception:
                try:
                    out_path.unlink()
                except OSError:
                    pass
                raise
            if written != entry["size"] or digest.hexdigest() != entry["sha256"]:
                try:
                    out_path.unlink()
                except OSError:
                    pass
                raise OtaVerificationError("ota_payload_digest_mismatch", f"digest mismatch while extracting {name}")
            out_path.chmod(0o700 if int(entry["mode"], 8) & 0o111 else 0o600)
            extracted_targets[name] = str(out_path)

    result = dict(verification)
    result["extractedRoot"] = str(extract_root)
    result["extractedManifest"] = str(extract_root / "manifest.json")
    result["extractedTargets"] = extracted_targets
    return result


def build_ota_apply_plan(
    verification_or_manifest: Mapping[str, Any],
    *,
    txn_id: Optional[str] = None,
    current_version: Optional[str] = None,
    extracted_targets: Optional[Mapping[str, str]] = None,
) -> dict[str, Any]:
    """Generate a transactional remote staging, apply, and rollback plan for backend.py."""
    if "manifest" in verification_or_manifest and isinstance(verification_or_manifest["manifest"], Mapping):
        manifest = validate_ota_manifest(verification_or_manifest["manifest"])
        source_targets = verification_or_manifest.get("extractedTargets")
        if extracted_targets is None and isinstance(source_targets, Mapping):
            extracted_targets = {str(k): str(v) for k, v in source_targets.items()}
    else:
        manifest = validate_ota_manifest(verification_or_manifest)

    if txn_id is None:
        resolved_txn = secrets.token_hex(12)
    else:
        if not isinstance(txn_id, str) or _TXN_ID_RE.fullmatch(txn_id) is None:
            raise OtaVerificationError("ota_manifest_invalid", "txn_id must be 16..32 lowercase hex characters")
        resolved_txn = txn_id

    staging_dir = f"/data/local/tmp/.ota-{resolved_txn}"
    backup_dir = f"{staging_dir}/backup"
    apply_steps: list[dict[str, Any]] = []
    rollback_steps: list[dict[str, Any]] = []

    for name in manifest["apply"]:
        entry = manifest["targets"][name]
        spec = OTA_TARGET_SPECS[name]
        filename = PurePosixPath(entry["path"]).name
        staged_remote = f"{staging_dir}/{filename}"
        local_path = (
            str(extracted_targets[name])
            if extracted_targets is not None and name in extracted_targets
            else entry["path"]
        )
        if name == "daemon":
            backup_remote = f"{backup_dir}/xenoid-daemon.prev.apk"
            apply_steps.append(
                {
                    "action": "install_apk",
                    "backupRemotePath": backup_remote,
                    "kind": "apk",
                    "localPath": local_path,
                    "mode": entry["mode"],
                    "restartHint": spec.restart_hint,
                    "sha256": entry["sha256"],
                    "size": entry["size"],
                    "stagedRemotePath": staged_remote,
                    "target": name,
                }
            )
            rollback_steps.append(
                {
                    "action": "reinstall_backup_apk",
                    "backupRemotePath": backup_remote,
                    "kind": "apk",
                    "restartHint": spec.restart_hint,
                    "target": name,
                }
            )
        else:
            remote_path = entry["remotePath"]
            backup_remote = f"{backup_dir}/{name}"
            apply_steps.append(
                {
                    "action": "atomic_replace",
                    "backupRemotePath": backup_remote,
                    "kind": "binary",
                    "localPath": local_path,
                    "mode": entry["mode"],
                    "remotePath": remote_path,
                    "restartHint": spec.restart_hint,
                    "sha256": entry["sha256"],
                    "size": entry["size"],
                    "stagedRemotePath": staged_remote,
                    "target": name,
                }
            )
            rollback_steps.append(
                {
                    "action": "restore_or_remove_binary",
                    "backupRemotePath": backup_remote,
                    "kind": "binary",
                    "mode": entry["mode"],
                    "remotePath": remote_path,
                    "restartHint": spec.restart_hint,
                    "target": name,
                }
            )

    rollback_steps.reverse()

    version_relation: Optional[str] = None
    if current_version is not None:
        cmp_result = compare_versions(current_version, manifest["version"])
        version_relation = "upgrade" if cmp_result < 0 else "downgrade" if cmp_result > 0 else "same"

    plan: dict[str, Any] = {
        "schema": OTA_APPLY_PLAN_SCHEMA,
        "txnId": resolved_txn,
        "version": manifest["version"],
        "channel": manifest["channel"],
        "minRuntimeSchema": manifest["minRuntimeSchema"],
        "stagingDir": staging_dir,
        "backupDir": backup_dir,
        "stagedManifestPath": f"{staging_dir}/manifest.json",
        "applySteps": apply_steps,
        "rollbackSteps": rollback_steps,
        "cleanupPaths": [staging_dir],
        "requireLiveAcceptance": True,
    }
    if current_version is not None:
        plan["currentVersion"] = current_version
        plan["versionRelation"] = version_relation
    return plan


def _cli_manifest(args: argparse.Namespace) -> int:
    signing_key = load_signing_key_from_env()
    epoch: Optional[int] = None
    if args.source_date_epoch is not None:
        try:
            epoch = int(args.source_date_epoch, 10)
        except ValueError:
            print("source_date_epoch_invalid", file=sys.stderr)
            return 64
        if epoch < 0:
            print("source_date_epoch_invalid", file=sys.stderr)
            return 64
    manifest = create_ota_manifest(
        Path(args.staging_root),
        version=args.version,
        channel=args.channel,
        min_runtime_schema=args.min_runtime_schema,
        source_date_epoch=epoch,
        signing_key=signing_key,
    )
    output_path = Path(args.out) if args.out else Path(args.staging_root) / "manifest.json"
    output_path.write_bytes(canonical_manifest_bytes(manifest, include_signature=True) + b"\n")
    output_path.chmod(0o644)
    return 0


def _cli_verify(args: argparse.Namespace) -> int:
    report = verify_ota_bundle(
        args.bundle,
        pubkey_b64=args.pubkey,
        require_signature=bool(args.require_signature),
        current_runtime_schema=args.current_runtime_schema,
        require_all_targets=bool(args.require_all_targets),
        check_sensitive=bool(args.check_sensitive),
    )
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m xenoid.ota")
    sub = parser.add_subparsers(dest="command", required=True)

    m = sub.add_parser("manifest")
    m.add_argument("--staging-root", required=True)
    m.add_argument("--version", required=True)
    m.add_argument("--channel", default=DEFAULT_OTA_CHANNEL)
    m.add_argument("--min-runtime-schema", type=int, default=DEFAULT_MIN_RUNTIME_SCHEMA)
    m.add_argument("--source-date-epoch", default=None)
    m.add_argument("--out", default=None)

    v = sub.add_parser("verify")
    v.add_argument("bundle")
    v.add_argument("--pubkey", default=None)
    v.add_argument("--require-signature", action="store_true")
    v.add_argument("--current-runtime-schema", type=int, default=DEFAULT_MIN_RUNTIME_SCHEMA)
    v.add_argument("--require-all-targets", action="store_true")
    v.add_argument("--check-sensitive", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            return _cli_manifest(args)
        if args.command == "verify":
            return _cli_verify(args)
    except OtaVerificationError as exc:
        print(exc.code, file=sys.stderr)
        return 64 if exc.code == "release_version_invalid" else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
