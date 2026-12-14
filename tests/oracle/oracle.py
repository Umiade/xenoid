#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Differential oracle harness for Xenoid archetypes and runtime probe JSON."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]
ORACLE_DIR = Path(__file__).resolve().parent
DEFAULT_EXPECTED_DIR = ORACLE_DIR / "expected"
DEFAULT_DEVIATIONS_FILE = ORACLE_DIR / "deviations.txt"
DEFAULT_ARCHETYPES_DIR = ROOT / "data" / "archetypes"

RECORD_END_KEY = "__end__"
RECORD_END_VALUE = "ok"
RECORD_END_LINE = "@ __end__: ok"

FILESYSTEM_PROBE_SCHEMA = "dev.xenoid.filesystem-runtime-probe/v1"
STEALTH_PROBE_SCHEMA = "dev.xenoid.stealth-runtime-probe/v1"
ARCHETYPE_SCHEMA = "dev.xenoid.fingerprint/v1"

PROFILE_TO_ARCHETYPE: dict[str, str] = {
    "pixel-6-pro-a13": "pixel-6-pro",
    "nothing-phone-1-a15": "nothing-phone-1",
    "pixel-6-pro-a16": "pixel-6-pro-a16",
}

_KERNEL_MAJOR_MINOR_RE = re.compile(r"^([0-9]+\.[0-9]+)")
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_PROFILE_API_SUFFIX_RE = re.compile(r"-a[0-9]+$")


class OracleFormatError(ValueError):
    """Raised when an oracle record, deviation file, or probe JSON is malformed."""


@dataclass(frozen=True)
class Deviation:
    profile: str
    key: str
    xenoid_value: str
    reason: str
    line_number: int = 0


@dataclass(frozen=True)
class KeyDiff:
    key: str
    status: str
    expected: Optional[str]
    actual: Optional[str]
    deviation_value: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "status": self.status,
            "expected": self.expected,
            "actual": self.actual,
        }
        if self.deviation_value is not None:
            out["deviationValue"] = self.deviation_value
        if self.reason is not None:
            out["reason"] = self.reason
        return out


@dataclass(frozen=True)
class CompareResult:
    profile: str
    ok: bool
    matched: tuple[str, ...]
    accepted_deviations: tuple[KeyDiff, ...]
    failures: tuple[KeyDiff, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "ok": self.ok,
            "matchedCount": len(self.matched),
            "acceptedDeviationCount": len(self.accepted_deviations),
            "failureCount": len(self.failures),
            "acceptedDeviations": [item.to_dict() for item in self.accepted_deviations],
            "failures": [item.to_dict() for item in self.failures],
        }


def _validate_record_key(key: str, *, context: str) -> None:
    if not key or key != key.strip():
        raise OracleFormatError(f"{context}: record key must be non-empty with no leading/trailing spaces")
    if ": " in key:
        raise OracleFormatError(f"{context}: record key must not contain ': ': {key!r}")
    if "\n" in key or "\r" in key:
        raise OracleFormatError(f"{context}: record key must be single-line: {key!r}")


def _validate_record_value(value: str, *, context: str) -> None:
    if "\n" in value or "\r" in value:
        raise OracleFormatError(f"{context}: record value must be single-line: {value!r}")


def parse_record_text(
    text: str,
    *,
    source: str = "<memory>",
    require_sorted: bool = True,
) -> dict[str, str]:
    records: dict[str, str] = {}
    last_key: Optional[str] = None
    seen_end = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line.startswith("@ "):
            raise OracleFormatError(f"{source}:{lineno}: expected '@ <key>: <value>', got {raw_line!r}")
        body = raw_line[2:]
        if ": " not in body:
            raise OracleFormatError(f"{source}:{lineno}: missing ': ' separator in {raw_line!r}")
        key, value = body.split(": ", 1)
        _validate_record_key(key, context=f"{source}:{lineno}")
        _validate_record_value(value, context=f"{source}:{lineno}")

        if key == RECORD_END_KEY:
            if seen_end:
                raise OracleFormatError(f"{source}:{lineno}: duplicate __end__ sentinel")
            if value != RECORD_END_VALUE:
                raise OracleFormatError(
                    f"{source}:{lineno}: invalid __end__ sentinel value {value!r}; expected {RECORD_END_VALUE!r}"
                )
            seen_end = True
            continue

        if seen_end:
            raise OracleFormatError(f"{source}:{lineno}: record {key!r} appears after {RECORD_END_LINE!r}")
        if key in records:
            raise OracleFormatError(f"{source}:{lineno}: duplicate record key {key!r}")
        if require_sorted and last_key is not None and key < last_key:
            raise OracleFormatError(
                f"{source}:{lineno}: record keys are not sorted ({key!r} after {last_key!r})"
            )
        records[key] = value
        last_key = key

    if not seen_end:
        raise OracleFormatError(f"{source}: missing final sentinel {RECORD_END_LINE!r}")
    return records


def load_record_file(path: Path, *, require_sorted: bool = True) -> dict[str, str]:
    return parse_record_text(
        path.read_text(encoding="utf-8"),
        source=str(path),
        require_sorted=require_sorted,
    )


def format_record(records: Mapping[str, str], *, comments: Sequence[str] = ()) -> str:
    lines: list[str] = []
    for comment in comments:
        for part in str(comment).splitlines():
            lines.append(f"# {part}" if part else "#")
    for key in sorted(records):
        if key == RECORD_END_KEY:
            raise OracleFormatError("record map must not include reserved sentinel key '__end__'")
        value = str(records[key])
        _validate_record_key(key, context="format_record")
        _validate_record_value(value, context="format_record")
        lines.append(f"@ {key}: {value}")
    lines.append(RECORD_END_LINE)
    return "\n".join(lines) + "\n"


def write_record_file(
    path: Path,
    records: Mapping[str, str],
    *,
    comments: Sequence[str] = (),
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(format_record(records, comments=comments), encoding="utf-8")


def parse_deviations_text(text: str, *, source: str = "<memory>") -> tuple[Deviation, ...]:
    items: list[Deviation] = []
    seen: set[tuple[str, str]] = set()

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = [part.strip() for part in raw_line.split("|")]
        if len(parts) != 4:
            raise OracleFormatError(
                f"{source}:{lineno}: expected 4 pipe-delimited fields "
                "'profile | key | xenoid_value | reason'"
            )
        profile, key, xenoid_value, reason = parts
        if not profile:
            raise OracleFormatError(f"{source}:{lineno}: empty profile field")
        _validate_record_key(key, context=f"{source}:{lineno}")
        if key == RECORD_END_KEY:
            raise OracleFormatError(f"{source}:{lineno}: cannot register deviation for '__end__'")
        if not xenoid_value:
            raise OracleFormatError(f"{source}:{lineno}: empty xenoid_value field")
        _validate_record_value(xenoid_value, context=f"{source}:{lineno}")
        if not reason:
            raise OracleFormatError(f"{source}:{lineno}: empty reason field")
        pair = (profile, key)
        if pair in seen:
            raise OracleFormatError(f"{source}:{lineno}: duplicate deviation for ({profile!r}, {key!r})")
        seen.add(pair)
        items.append(
            Deviation(
                profile=profile,
                key=key,
                xenoid_value=xenoid_value,
                reason=reason,
                line_number=lineno,
            )
        )

    return tuple(items)


def load_deviations_file(path: Path) -> tuple[Deviation, ...]:
    return parse_deviations_text(path.read_text(encoding="utf-8"), source=str(path))


def compare_records(
    profile: str,
    expected: Mapping[str, str],
    actual: Mapping[str, str],
    deviations: Sequence[Deviation] = (),
) -> CompareResult:
    wildcard_devs = {item.key: item for item in deviations if item.profile == "*"}
    profile_devs = {item.key: item for item in deviations if item.profile == profile}

    matched: list[str] = []
    accepted: list[KeyDiff] = []
    failures: list[KeyDiff] = []

    for key in sorted(set(expected) | set(actual)):
        in_expected = key in expected
        in_actual = key in actual
        dev = profile_devs.get(key) or wildcard_devs.get(key)

        if in_expected and not in_actual:
            failures.append(
                KeyDiff(
                    key=key,
                    status="missing_key",
                    expected=expected[key],
                    actual=None,
                    deviation_value=dev.xenoid_value if dev else None,
                    reason=dev.reason if dev else None,
                )
            )
            continue

        if in_actual and not in_expected:
            failures.append(
                KeyDiff(
                    key=key,
                    status="extra_key",
                    expected=None,
                    actual=actual[key],
                )
            )
            continue

        exp_val = expected[key]
        act_val = actual[key]

        if dev is None:
            if act_val == exp_val:
                matched.append(key)
            else:
                failures.append(
                    KeyDiff(
                        key=key,
                        status="mismatch",
                        expected=exp_val,
                        actual=act_val,
                    )
                )
            continue

        # Two-way deviation verification:
        # 1. If actual already matches expected hardware behavior, fail as stale_deviation.
        # 2. If actual matches the documented xenoid_value, accept as accepted_deviation.
        # 3. Any third value fails as deviation_drifted.
        if act_val == exp_val:
            failures.append(
                KeyDiff(
                    key=key,
                    status="stale_deviation",
                    expected=exp_val,
                    actual=act_val,
                    deviation_value=dev.xenoid_value,
                    reason=dev.reason,
                )
            )
        elif act_val == dev.xenoid_value:
            accepted.append(
                KeyDiff(
                    key=key,
                    status="accepted_deviation",
                    expected=exp_val,
                    actual=act_val,
                    deviation_value=dev.xenoid_value,
                    reason=dev.reason,
                )
            )
        else:
            failures.append(
                KeyDiff(
                    key=key,
                    status="deviation_drifted",
                    expected=exp_val,
                    actual=act_val,
                    deviation_value=dev.xenoid_value,
                    reason=dev.reason,
                )
            )

    return CompareResult(
        profile=profile,
        ok=(len(failures) == 0),
        matched=tuple(matched),
        accepted_deviations=tuple(accepted),
        failures=tuple(failures),
    )


def _bool_str(value: bool) -> str:
    return "true" if value else "false"


def _parity_str(ok: bool) -> str:
    return "match" if ok else "mismatch"


def _kernel_major_minor(release: str) -> str:
    match = _KERNEL_MAJOR_MINOR_RE.match(release.strip())
    return match.group(1) if match else "unknown"


def _gpu_vendor_family(gpu: Mapping[str, Any]) -> str:
    vendor = str(gpu.get("vendor") or "").strip().lower()
    vk_driver_id = str(gpu.get("vkDriverId") or "").strip()
    if vk_driver_id == "9" or vendor == "arm":
        return "arm_mali"
    if vk_driver_id == "8" or "qualcomm" in vendor:
        return "qualcomm_adreno"
    return vendor.replace(" ", "_") or "unknown"


def _cpu_topology_summary(cores: Sequence[Mapping[str, Any]]) -> str:
    counts: dict[str, int] = {}
    order: list[str] = []
    for core in cores:
        model = str(core.get("model") or "unknown").strip()
        if model not in counts:
            counts[model] = 0
            order.append(model)
        counts[model] += 1
    return "+".join(f"{counts[model]}x{model}" for model in order)


def _default_soc_family(platform: str) -> str:
    plat = platform.lower()
    if plat.startswith(("sm", "qcm", "sdm", "lahaina", "taro", "kalama", "parrot", "holi", "blair")):
        return "qcom_sm"
    return "google_gs"


def _keymint_attestation_version(api_level: int) -> str:
    if api_level >= 36:
        return "400"
    if api_level >= 34:
        return "300"
    return "200"


def normalize_archetype_record(
    archetype_json: Mapping[str, Any],
    probe_json: Optional[Mapping[str, Any]] = None,
) -> dict[str, str]:
    """Extract deterministic, non-unique surface contract keys from an archetype JSON.

    Volatile per-instance fields (ids, serials, battery charge counters, thermal
    temperatures, build timestamps, and commit hashes) are intentionally excluded.
    When ``probe_json`` is provided, normalized runtime probe invariants are merged.
    """
    if not isinstance(archetype_json, Mapping) or archetype_json.get("schema") != ARCHETYPE_SCHEMA:
        raise OracleFormatError(f"archetype JSON must use schema {ARCHETYPE_SCHEMA!r}")

    build = archetype_json.get("build")
    display = archetype_json.get("display")
    memory = archetype_json.get("memory")
    storage = archetype_json.get("storage")
    cpu = archetype_json.get("cpu")
    gpu = archetype_json.get("gpu") or {}
    kernel = archetype_json.get("kernel") or {}
    radio = archetype_json.get("radio") or {}
    input_cfg = archetype_json.get("input") or {}
    sensors = archetype_json.get("sensors") or []
    cameras = archetype_json.get("cameras") or []

    if not isinstance(build, Mapping):
        raise OracleFormatError("archetype JSON missing 'build' object")
    if not isinstance(display, Mapping):
        raise OracleFormatError("archetype JSON missing 'display' object")
    if not isinstance(memory, Mapping):
        raise OracleFormatError("archetype JSON missing 'memory' object")
    if not isinstance(storage, Mapping):
        raise OracleFormatError("archetype JSON missing 'storage' object")
    if not isinstance(cpu, Mapping) or not isinstance(cpu.get("cores"), list):
        raise OracleFormatError("archetype JSON missing 'cpu.cores' list")

    api_level = int(build.get("sdk") or 33)
    platform = str(build["platform"])
    soc_family = str(archetype_json.get("socFamily") or _default_soc_family(platform))
    isa_tier = str(archetype_json.get("isaLevel") or "armv8.2")
    memory_gib = max(1, round(int(memory["totalBytes"]) / (1024 ** 3)))
    cores = cpu["cores"]

    record: dict[str, str] = {
        "android.api": str(api_level),
        "android.first_api": str(int(build["first_api_level"])),
        "android.release": str(build["release"]),
        "arch.abi": str(build.get("abi") or "arm64-v8a"),
        "arch.isa_tier": isa_tier,
        "build.brand": str(build["brand"]),
        "build.device": str(build["device"]),
        "build.hardware": str(build["hardware"]),
        "build.manufacturer": str(build["manufacturer"]),
        "build.model": str(build["model"]),
        "build.platform": platform,
        "build.sku": str(build["sku"]),
        "build.tags": str(build.get("tags") or "release-keys"),
        "build.type": str(build.get("type") or "user"),
        "cpu.core_count": str(len(cores)),
        "cpu.implementer": str(cpu.get("implementer") or "0x41").lower(),
        "cpu.topology": _cpu_topology_summary(cores),
        "display.dpi": str(int(display["densityDpi"])),
        "display.fb_name": str(display.get("fbName") or ""),
        "display.height": str(int(display["height"])),
        "display.refresh_hz": str(int(display["defaultRefreshRateHz"])),
        "display.width": str(int(display["width"])),
        "google.offline_seeded_fcm": "unsupported",
        "google.signature_model": "restricted-spoofing",
        "gpu.renderer": str(gpu.get("renderer") or ""),
        "gpu.vendor": str(gpu.get("vendor") or ""),
        "gpu.vendor_family": _gpu_vendor_family(gpu),
        "gpu.vk_driver_id": str(gpu.get("vkDriverId") or ""),
        "gpu.vk_vendor_id": str(gpu.get("vkVendorId") or "").lower(),
        "hal.camera_count": str(len(cameras)),
        "hal.camera_level": "limited",
        "hal.drm_mode": "widevine-l3-identity-aidl",
        "hal.sensor_count": str(len(sensors)),
        "input.touchscreen": str(input_cfg.get("name") or ""),
        "kernel.major_minor": _kernel_major_minor(str(kernel.get("release") or "")),
        "kernel.tty": str(kernel.get("tty") or build.get("kernel_tty") or ""),
        "keymint.attestation_version": _keymint_attestation_version(api_level),
        "keymint.execution": "software-ta-tee1",
        "keymint.strongbox": "unsupported",
        "memory.gib": str(memory_gib),
        "radio.backend": "legacy-vendor-ril" if api_level <= 33 else "aidl-radio-v1",
        "radio.bluetooth_oui": str(radio.get("bluetoothOui") or "").upper(),
        "radio.imei_tac": str(radio.get("imeiTac") or ""),
        "radio.lte_band_count": str(len(radio.get("lteBands") or ())),
        "soc.family": soc_family,
        "soc.model": str(build["soc_model"]),
        "storage.capacity_gb": str(storage.get("variant") or ""),
        "storage.mount_source": str(storage.get("mountSource") or ""),
        "storage.privileged_backing_fs": "ext4",
        "storage.technology": str(storage.get("technology") or ""),
        "storage.unprivileged_fs": str(storage.get("filesystem") or "f2fs"),
    }

    if probe_json is not None:
        record.update(normalize_probe_json(probe_json))

    return dict(sorted(record.items()))


def _parse_mountinfo_fs_and_source(line: str) -> tuple[str, str]:
    tokens = line.split()
    if "-" not in tokens:
        return "", ""
    sep = tokens.index("-")
    if sep + 2 >= len(tokens):
        return "", ""
    return tokens[sep + 1], tokens[sep + 2]


def _parse_mounts_fs_and_source(line: str) -> tuple[str, str]:
    tokens = line.split()
    if len(tokens) < 3:
        return "", ""
    return tokens[2], tokens[0]


def _valid_fsid(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX16_RE.fullmatch(value)) and value != "0" * 16


def _directories_clean(directories: Mapping[str, Any]) -> bool:
    if not directories:
        return False
    for entry in directories.values():
        if not isinstance(entry, Mapping):
            return False
        err = entry.get("errno")
        lerr = entry.get("libcErrno")
        if err not in (0, 13) or lerr != err:
            return False
        if err == 0 and entry.get("complete") is not True:
            return False
        if entry.get("hidden") != 0 or entry.get("libcHidden") != 0 or entry.get("tailLeaks") != 0:
            return False
    return True


def _statfs_channels_agree(
    surface: Mapping[str, Any],
    channels: Sequence[str],
    *,
    check_geometry: bool = False,
) -> tuple[bool, str, Optional[str]]:
    magics: set[str] = set()
    fsids: set[str] = set()
    geoms: set[tuple[Any, Any, Any]] = set()
    for ch in channels:
        op = surface.get(ch)
        if not isinstance(op, Mapping):
            return False, "", None
        if op.get("return") != 0 or op.get("errno") != 0:
            return False, "", None
        magic = str(op.get("type") or "").lower()
        if not magic:
            return False, "", None
        magics.add(magic)
        if check_geometry:
            geoms.add((op.get("bsize"), op.get("blocks"), op.get("namelen")))
            fsid = op.get("fsid")
            if not _valid_fsid(fsid):
                return False, magic, None
            fsids.add(str(fsid).lower())
    if len(magics) != 1:
        return False, "", None
    if check_geometry and (len(geoms) != 1 or len(fsids) != 1):
        return False, next(iter(magics)), None
    return True, next(iter(magics)), (next(iter(fsids)) if fsids else None)


def _normalize_filesystem_probe(doc: Mapping[str, Any]) -> dict[str, str]:
    ordinary = doc.get("ordinary")
    isolated = doc.get("isolated")
    if not isinstance(ordinary, Mapping) or not isinstance(isolated, Mapping):
        raise OracleFormatError("filesystem probe JSON missing 'ordinary' or 'isolated' objects")
    iso_native = isolated.get("native") if isinstance(isolated.get("native"), Mapping) else {}

    ord_uid = ordinary.get("uid")
    iso_uid = iso_native.get("uid")
    ord_in_range = isinstance(ord_uid, int) and not isinstance(ord_uid, bool) and (10000 <= ord_uid % 100000 < 90000)
    iso_in_range = isinstance(iso_uid, int) and not isinstance(iso_uid, bool) and (90000 <= iso_uid % 100000 < 100000)
    uid_distinct = ord_in_range and iso_in_range and ord_uid != iso_uid

    ord_data = ordinary.get("data") if isinstance(ordinary.get("data"), Mapping) else {}
    ord_app = ordinary.get("appData") if isinstance(ordinary.get("appData"), Mapping) else {}
    ord_sys = ordinary.get("system") if isinstance(ordinary.get("system"), Mapping) else {}
    iso_data = iso_native.get("data") if isinstance(iso_native.get("data"), Mapping) else {}

    data_ok, data_magic, data_fsid = _statfs_channels_agree(ord_data, ("libc", "raw"), check_geometry=True)
    app_ok, app_magic, app_fsid = _statfs_channels_agree(ord_app, ("libc", "raw", "rawFd"), check_geometry=True)
    sys_ok, sys_magic, _ = _statfs_channels_agree(ord_sys, ("libc", "raw", "rawFd"), check_geometry=False)
    iso_data_ok, iso_data_magic, _ = _statfs_channels_agree(iso_data, ("libc", "raw"), check_geometry=False)

    data_libc_raw_parity = data_ok and app_ok and data_magic == app_magic
    fsid_parity = data_ok and app_ok and data_fsid is not None and data_fsid == app_fsid
    data_iso_parity = data_ok and iso_data_ok and data_magic == iso_data_magic

    mi_fs, mi_src = _parse_mountinfo_fs_and_source(str(ordinary.get("mountinfoData") or ""))
    mt_fs, mt_src = _parse_mounts_fs_and_source(str(ordinary.get("mountsData") or ""))
    if mi_fs and mi_fs == mt_fs and mi_src == mt_src:
        mount_fs = mi_fs
    elif mi_fs or mt_fs:
        mount_fs = "diverged"
    else:
        mount_fs = "missing"

    iso_mi_fs, iso_mi_src = _parse_mountinfo_fs_and_source(str(iso_native.get("mountinfoData") or ""))
    iso_mt_fs, iso_mt_src = _parse_mounts_fs_and_source(str(iso_native.get("mountsData") or ""))
    mount_iso_parity = (
        mount_fs not in ("diverged", "missing")
        and iso_mi_fs == mount_fs
        and iso_mt_fs == mount_fs
        and iso_mi_src == mi_src
        and iso_mt_src == mt_src
    )

    ord_crypto_state = str(ordinary.get("cryptoState") or "")
    ord_crypto_type = str(ordinary.get("cryptoType") or "")
    crypto_iso_parity = (
        ord_crypto_state == str(iso_native.get("cryptoState") or "")
        and ord_crypto_type == str(iso_native.get("cryptoType") or "")
    )

    control_hidden = (
        ordinary.get("controlPackageVisible") is False
        and ordinary.get("controlPackageListed") is False
        and ordinary.get("controlLauncherVisible") is False
    )

    ord_dirs = ordinary.get("directories") if isinstance(ordinary.get("directories"), Mapping) else {}
    iso_dirs = iso_native.get("directories") if isinstance(iso_native.get("directories"), Mapping) else {}
    dirs_clean = _directories_clean(ord_dirs) and _directories_clean(iso_dirs)

    return dict(
        sorted(
            {
                "probe.control_package.hidden": _bool_str(control_hidden),
                "probe.crypto.isolated_parity": _parity_str(crypto_iso_parity),
                "probe.crypto.state": ord_crypto_state,
                "probe.crypto.type": ord_crypto_type,
                "probe.fs.data_fsid_parity": _parity_str(fsid_parity),
                "probe.fs.data_isolated_parity": _parity_str(data_iso_parity),
                "probe.fs.data_libc_raw_parity": _parity_str(data_libc_raw_parity),
                "probe.fs.data_magic": data_magic or "unknown",
                "probe.fs.data_mount_fstype": mount_fs,
                "probe.fs.data_mount_isolated_parity": _parity_str(mount_iso_parity),
                "probe.fs.directories_clean": _bool_str(dirs_clean),
                "probe.fs.system_libc_raw_parity": _parity_str(sys_ok),
                "probe.fs.system_magic": sys_magic or "unknown",
                "probe.ok": _bool_str(doc.get("ok") is True and isolated.get("ok") is True),
                "probe.schema": FILESYSTEM_PROBE_SCHEMA,
                "probe.uid.isolated_app_range": _bool_str(iso_in_range),
                "probe.uid.isolated_distinct": _bool_str(uid_distinct),
                "probe.uid.ordinary_app_range": _bool_str(ord_in_range),
            }.items()
        )
    )


def _statx_list_ok(items: Any) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, Mapping):
            return False
        if item.get("rawErrno") not in (2, 13):
            return False
        if item.get("libcErrno") != item.get("rawErrno"):
            return False
    return True


def _prop_surface_clean(props: Mapping[str, Any]) -> bool:
    return (
        isinstance(props.get("enumeratedCount"), int)
        and props["enumeratedCount"] > 0
        and props.get("leakedCount") == 0
        and not props.get("hiddenVisible")
        and isinstance(props.get("areasRead"), int)
        and props["areasRead"] > 0
        and not props.get("readerMismatches")
        and not props.get("rawAreaLeaks")
    )


def _normalize_stealth_probe(doc: Mapping[str, Any]) -> dict[str, str]:
    ordinary = doc.get("ordinary")
    isolated = doc.get("isolated")
    if not isinstance(ordinary, Mapping):
        raise OracleFormatError("stealth probe JSON missing 'ordinary' object")
    if not isinstance(isolated, Mapping):
        isolated = {}

    ord_native = ordinary.get("native") if isinstance(ordinary.get("native"), Mapping) else {}
    iso_skipped = isolated.get("skipped") is True
    iso_native = isolated.get("native") if isinstance(isolated.get("native"), Mapping) else {}

    out: dict[str, str] = {
        "probe.case": str(doc.get("case") or "all"),
        "probe.ok": _bool_str(doc.get("ok") is True),
        "probe.schema": STEALTH_PROBE_SCHEMA,
    }

    if not iso_skipped:
        ord_uid = ord_native.get("uid")
        iso_uid = iso_native.get("uid")
        ord_in_range = isinstance(ord_uid, int) and not isinstance(ord_uid, bool) and (10000 <= ord_uid % 100000 < 90000)
        iso_in_range = isinstance(iso_uid, int) and not isinstance(iso_uid, bool) and (90000 <= iso_uid % 100000 < 100000)
        out["probe.uid.ordinary_app_range"] = _bool_str(ord_in_range)
        out["probe.uid.isolated_app_range"] = _bool_str(iso_in_range)
        out["probe.uid.isolated_distinct"] = _bool_str(
            isolated.get("ok") is True and ord_in_range and iso_in_range and ord_uid != iso_uid
        )

    # Access / directory / SELinux / kernel surfaces
    if isinstance(ordinary.get("packages"), Mapping):
        pkgs = ordinary["packages"]
        ctrl_hidden = (
            pkgs.get("controlPackageNameNotFound") is True
            and pkgs.get("controlPackageVisible") is False
            and pkgs.get("controlPackageListed") is False
            and pkgs.get("controlLauncherVisible") is False
            and (
                iso_skipped
                or (
                    isolated.get("controlPackageVisible") is False
                    and isolated.get("controlLauncherVisible") is False
                )
            )
        )
        out["probe.control_package.hidden"] = _bool_str(ctrl_hidden)

    if isinstance(ord_native.get("directories"), Mapping):
        ord_clean = _directories_clean(ord_native["directories"])
        iso_clean = True if iso_skipped else _directories_clean(iso_native.get("directories") or {})
        out["probe.fs.directories_clean"] = _bool_str(ord_clean and iso_clean)

    if "statxHidden" in ord_native:
        ord_statx = _statx_list_ok(ord_native.get("statxHidden"))
        iso_statx = True if iso_skipped else _statx_list_ok(iso_native.get("statxHidden"))
        out["probe.fs.statx_libc_raw_parity"] = _parity_str(ord_statx and iso_statx)

    if isinstance(ord_native.get("kernelAndSelinux"), Mapping):
        ord_ks = ord_native["kernelAndSelinux"]
        iso_ks = iso_native.get("kernelAndSelinux") if isinstance(iso_native.get("kernelAndSelinux"), Mapping) else {}
        ord_denied = (
            ord_ks.get("selinuxEnforceOpenErrno") == 13
            and ord_ks.get("selinuxEnforceAccessRErrno") == 13
            and (ord_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
            and (ord_ks.get("selinuxEnforceStatx") or {}).get("libcErrno") == 0
        )
        iso_denied = True if iso_skipped else (
            iso_ks.get("selinuxEnforceOpenErrno") == 13
            and iso_ks.get("selinuxEnforceAccessRErrno") == 13
            and (iso_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
        )
        out["probe.selinux.enforce_denied"] = _bool_str(ord_denied and iso_denied)

        ord_dom = (
            str(ord_ks.get("attrCurrent") or "").startswith("u:r:untrusted_app")
            and ord_ks.get("selinuxXattrErrno") == 0
            and str(ord_ks.get("selinuxXattrValue") or "").startswith("u:r:untrusted_app")
        )
        iso_dom = True if iso_skipped else (
            str(iso_ks.get("attrCurrent") or "").startswith("u:r:isolated_app")
            and iso_ks.get("selinuxXattrErrno") == 0
            and str(iso_ks.get("selinuxXattrValue") or "").startswith("u:r:isolated_app")
        )
        out["probe.selinux.domain_coherence"] = _parity_str(ord_dom and iso_dom)
        out["probe.kernel.uname_machine"] = str(ord_ks.get("unameMachine") or "")
        out["probe.kernel.uname_major_minor"] = _kernel_major_minor(str(ord_ks.get("unameRelease") or ""))

    if isinstance(ord_native.get("accessExtended"), Mapping):
        ord_acc_ok = ord_native["accessExtended"].get("ok") is True
        iso_acc_ok = True if iso_skipped else (
            isinstance(iso_native.get("accessExtended"), Mapping)
            and iso_native["accessExtended"].get("ok") is True
        )
        out["probe.access.extended_ok"] = _bool_str(ord_acc_ok and iso_acc_ok)

    # Process coherence
    if isinstance(ord_native.get("processCoherence"), Mapping):
        ord_p = ord_native["processCoherence"].get("ok") is True
        iso_p = True if iso_skipped else (
            isinstance(iso_native.get("processCoherence"), Mapping)
            and iso_native["processCoherence"].get("ok") is True
        )
        out["probe.process.libc_raw_coherence"] = _parity_str(ord_p and iso_p)

    if isinstance(ordinary.get("webView"), Mapping):
        out["probe.webview.ok"] = _bool_str(ordinary["webView"].get("ok") is True)

    # Properties and Java identity coherence
    if isinstance(ord_native.get("properties"), Mapping):
        ord_props = ord_native["properties"]
        iso_props = iso_native.get("properties") if isinstance(iso_native.get("properties"), Mapping) else {}
        ord_ident = ord_props.get("identity") if isinstance(ord_props.get("identity"), Mapping) else {}
        iso_ident = iso_props.get("identity") if isinstance(iso_props.get("identity"), Mapping) else {}

        props_clean = _prop_surface_clean(ord_props) and (iso_skipped or _prop_surface_clean(iso_props))
        out["probe.props.clean"] = _bool_str(props_clean)
        if not iso_skipped:
            out["probe.props.isolated_parity"] = _parity_str(bool(ord_ident) and ord_ident == iso_ident)
        for prop_key, out_key in (
            ("ro.hardware", "probe.props.hardware"),
            ("ro.board.platform", "probe.props.platform"),
            ("ro.build.type", "probe.props.build_type"),
            ("ro.build.tags", "probe.props.build_tags"),
            ("ro.debuggable", "probe.props.debuggable"),
            ("ro.crypto.state", "probe.crypto.state"),
            ("ro.crypto.type", "probe.crypto.type"),
        ):
            if prop_key in ord_ident:
                out[out_key] = str(ord_ident[prop_key])

        if isinstance(ordinary.get("javaIdentity"), Mapping):
            jid = ordinary["javaIdentity"]
            java_parity = (
                jid.get("brand") == ord_ident.get("ro.product.brand")
                and jid.get("manufacturer") == ord_ident.get("ro.product.manufacturer")
                and jid.get("model") == ord_ident.get("ro.product.model")
                and jid.get("device") == ord_ident.get("ro.product.device")
                and jid.get("hardware") == ord_ident.get("ro.hardware")
                and jid.get("fingerprint") == ord_ident.get("ro.build.fingerprint")
                and jid.get("hasQpnpPon") is False
                and jid.get("hasTouchscreen") is True
            )
            out["probe.props.java_native_parity"] = _parity_str(java_parity)

    if isinstance(ordinary.get("getprop"), Mapping):
        gp = ordinary["getprop"]
        out["probe.props.getprop_clean"] = _bool_str(
            gp.get("exitCode") == 0
            and isinstance(gp.get("lineCount"), int)
            and gp["lineCount"] > 0
            and gp.get("leakedCount") == 0
        )

    if isinstance(ord_native.get("identityExtended"), Mapping):
        ord_id_ok = ord_native["identityExtended"].get("ok") is True
        iso_id_ok = True if iso_skipped else (
            isinstance(iso_native.get("identityExtended"), Mapping)
            and iso_native["identityExtended"].get("ok") is True
        )
        out["probe.identity.extended_ok"] = _bool_str(ord_id_ok and iso_id_ok)

    if isinstance(ordinary.get("accessibility"), Mapping):
        acc = ordinary["accessibility"]
        out["probe.accessibility.disabled"] = _bool_str(
            acc.get("managerEnabled") is False
            and acc.get("enabledServiceCount") == 0
            and str(acc.get("secureSetting") or "") == ""
        )

    # Graphics coherence (ordinary vs isolated, direct vs GetProcAddress)
    iso_gfx = isolated.get("graphics") if isinstance(isolated.get("graphics"), Mapping) else {}
    if isinstance(ord_native.get("eglGles"), Mapping):
        egl = ord_native["eglGles"]
        iso_egl = iso_gfx.get("eglGles") if isinstance(iso_gfx.get("eglGles"), Mapping) else None
        egl_ok = (
            egl.get("ok") is True
            and egl.get("drawReadbackOk") is True
            and egl.get("eglExtensionsForbidden") is False
            and not egl.get("forbiddenExtensions")
            and bool(egl.get("glVendor"))
            and egl.get("glVendor") == egl.get("procGlVendor")
            and bool(egl.get("glRenderer"))
            and egl.get("glRenderer") == egl.get("procGlRenderer")
        )
        if iso_egl is not None:
            egl_ok = egl_ok and (
                iso_egl.get("ok") is True
                and iso_egl.get("glVendor") == egl.get("glVendor")
                and iso_egl.get("glRenderer") == egl.get("glRenderer")
                and iso_egl.get("procGlVendor") == egl.get("glVendor")
                and iso_egl.get("procGlRenderer") == egl.get("glRenderer")
            )
        out["probe.gpu.gl_vendor"] = str(egl.get("glVendor") or "")
        out["probe.gpu.gl_renderer"] = str(egl.get("glRenderer") or "")
        out["probe.gpu.gles_coherence"] = _parity_str(egl_ok)

    if isinstance(ord_native.get("vulkan"), Mapping):
        vk = ord_native["vulkan"]
        iso_vk = iso_gfx.get("vulkan") if isinstance(iso_gfx.get("vulkan"), Mapping) else None
        vendor_id = vk.get("vendorId")
        vk_ok = (
            vk.get("ok") is True
            and not vk.get("multiFailures")
            and isinstance(vendor_id, int)
            and not isinstance(vendor_id, bool)
            and vk.get("procVendorId") == vendor_id
            and vk.get("props2VendorId") == vendor_id
            and bool(vk.get("deviceName"))
            and vk.get("procDeviceName") == vk.get("deviceName")
            and vk.get("props2DeviceName") == vk.get("deviceName")
        )
        if iso_vk is not None:
            vk_ok = vk_ok and (
                iso_vk.get("ok") is True
                and iso_vk.get("vendorId") == vendor_id
                and iso_vk.get("deviceName") == vk.get("deviceName")
            )
        out["probe.gpu.vk_vendor_id"] = (
            f"0x{vendor_id:04x}" if isinstance(vendor_id, int) and not isinstance(vendor_id, bool) else "unknown"
        )
        out["probe.gpu.vk_device_name"] = str(vk.get("deviceName") or "")
        out["probe.gpu.vk_coherence"] = _parity_str(vk_ok)

    # HAL surfaces
    if isinstance(ordinary.get("battery"), Mapping) and isinstance(ord_native.get("batterySysfs"), Mapping):
        bat = ordinary["battery"]
        bat_sys = ord_native["batterySysfs"]
        bat_ok = (
            bat.get("ok") is True
            and bat_sys.get("technologyErrno") == 0
            and bool(bat.get("technology"))
            and bat_sys.get("technology") == bat.get("technology")
            and bat_sys.get("capacity") == bat.get("level")
            and isinstance(bat.get("voltageMv"), int)
            and isinstance(bat_sys.get("voltageNowUv"), int)
            and abs(bat_sys["voltageNowUv"] - bat["voltageMv"] * 1000) <= 50000
        )
        out["probe.hal.battery_coherent"] = _bool_str(bat_ok)

    if isinstance(ordinary.get("sensors"), Mapping):
        out["probe.hal.sensors_ok"] = _bool_str(ordinary["sensors"].get("ok") is True)

    if isinstance(ordinary.get("camera"), Mapping):
        cam = ordinary["camera"]
        if cam.get("isLimitedLevel") is True and cam.get("isFullLevel") is False:
            cam_level = "limited"
        elif cam.get("isFullLevel") is True:
            cam_level = "full"
        else:
            cam_level = str(cam.get("hardwareLevel", "unknown"))
        out["probe.hal.camera_level"] = cam_level
        out["probe.hal.camera_ok"] = _bool_str(cam.get("ok") is True)

    if isinstance(ordinary.get("fingerprint"), Mapping):
        fp = ordinary["fingerprint"]
        out["probe.hal.fingerprint_unenrolled_ok"] = _bool_str(
            fp.get("featurePresent") is True
            and fp.get("managerPresent") is True
            and fp.get("hardwareDetected") is True
            and fp.get("hasEnrolled") is False
            and fp.get("biometricStrongStatus") == 11
        )

    if isinstance(ordinary.get("keystore"), Mapping):
        ks = ordinary["keystore"]
        out["probe.hal.keystore_ok"] = _bool_str(ks.get("ok") is True and ks.get("authRejected") is True)

    if isinstance(ordinary.get("features"), Mapping):
        feat = ordinary["features"]
        out["probe.hal.features_clean"] = _bool_str(
            not feat.get("missing") and not feat.get("presentForbidden")
        )

    if isinstance(ordinary.get("audio"), Mapping):
        out["probe.hal.audio_ok"] = _bool_str(ordinary["audio"].get("ok") is True)

    if isinstance(ordinary.get("gnss"), Mapping):
        out["probe.hal.gnss_ok"] = _bool_str(ordinary["gnss"].get("ok") is True)

    if isinstance(ordinary.get("telemetryAndImu"), Mapping):
        tel = ordinary["telemetryAndImu"]
        s1 = tel.get("sample1") if isinstance(tel.get("sample1"), Mapping) else {}
        raw_si = s1.get("rawSysinfo") if isinstance(s1.get("rawSysinfo"), Mapping) else {}
        libc_si = s1.get("libcSysinfo") if isinstance(s1.get("libcSysinfo"), Mapping) else {}
        meminfo = s1.get("meminfo") if isinstance(s1.get("meminfo"), Mapping) else {}
        total_raw = raw_si.get("totalramBytes", 0)
        total_libc = libc_si.get("totalramBytes", 0)
        total_mi = int(meminfo.get("memTotalKiB", 0)) * 1024
        free_raw = raw_si.get("freeramBytes", 0)
        free_libc = libc_si.get("freeramBytes", 0)
        free_mi = int(meminfo.get("memFreeKiB", 0)) * 1024
        sysinfo_ok = (
            raw_si.get("errno") == 0
            and libc_si.get("errno") == 0
            and meminfo.get("errno") == 0
            and total_raw > 0
            and total_raw == total_libc == total_mi
            and abs(free_raw - free_libc) <= 8192
            and abs(free_raw - free_mi) <= 8192
        )
        out["probe.telemetry.sysinfo_libc_raw_parity"] = _parity_str(sysinfo_ok)
        if isinstance(total_raw, int) and total_raw > 0:
            out["probe.telemetry.memory_gib"] = str(max(1, round(total_raw / (1024 ** 3))))

    return dict(sorted(out.items()))


def normalize_probe_json(probe_doc: Mapping[str, Any]) -> dict[str, str]:
    """Normalize live JSON output from stealth-runtime-probe or filesystem-runtime-probe."""
    if not isinstance(probe_doc, Mapping):
        raise OracleFormatError("probe JSON root must be an object")
    schema = probe_doc.get("schema")
    if schema == FILESYSTEM_PROBE_SCHEMA:
        return _normalize_filesystem_probe(probe_doc)
    if schema == STEALTH_PROBE_SCHEMA:
        return _normalize_stealth_probe(probe_doc)
    raise OracleFormatError(f"unsupported probe schema: {schema!r}")


def resolve_profile_archetype_id(profile: str, archetypes_dir: Path) -> str:
    if profile in PROFILE_TO_ARCHETYPE:
        return PROFILE_TO_ARCHETYPE[profile]
    if (archetypes_dir / f"{profile}.json").is_file():
        return profile
    stripped = _PROFILE_API_SUFFIX_RE.sub("", profile)
    if stripped != profile and (archetypes_dir / f"{stripped}.json").is_file():
        return stripped
    raise OracleFormatError(f"cannot map oracle profile {profile!r} to an archetype in {archetypes_dir}")


def _load_archetype_json(archetype_id: str, archetypes_dir: Path) -> dict[str, Any]:
    candidate = archetypes_dir / f"{archetype_id}.json"
    if not candidate.is_file():
        src_dir = str(ROOT / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from xenoid.archetypes import normalize_archetype_id

        normalized = normalize_archetype_id(archetype_id)
        candidate = archetypes_dir / f"{normalized}.json"
    if not candidate.is_file():
        raise OracleFormatError(f"unknown archetype {archetype_id!r} (looked in {archetypes_dir})")
    doc = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise OracleFormatError(f"{candidate}: expected JSON object")
    return doc


def _load_actual_input(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith("{"):
        doc = json.loads(text)
        if not isinstance(doc, Mapping):
            raise OracleFormatError(f"{path}: expected JSON object")
        if doc.get("schema") == ARCHETYPE_SCHEMA:
            return normalize_archetype_record(doc)
        return normalize_probe_json(doc)
    return parse_record_text(text, source=str(path), require_sorted=False)


def run_check(
    *,
    expected_dir: Path = DEFAULT_EXPECTED_DIR,
    deviations_file: Path = DEFAULT_DEVIATIONS_FILE,
    archetypes_dir: Path = DEFAULT_ARCHETYPES_DIR,
) -> dict[str, Any]:
    expected_files = sorted(expected_dir.glob("*.txt"))
    if not expected_files:
        raise OracleFormatError(f"no expected profile records found under {expected_dir}")

    deviations = load_deviations_file(deviations_file)
    known_profiles = {path.stem for path in expected_files}
    orphan_errors: list[str] = []

    for dev in deviations:
        if dev.profile != "*" and dev.profile not in known_profiles:
            orphan_errors.append(
                f"{deviations_file}:{dev.line_number}: unknown profile {dev.profile!r}"
            )

    used_deviations: set[tuple[str, str]] = set()
    profile_reports: list[dict[str, Any]] = []
    all_ok = not orphan_errors

    for expected_path in expected_files:
        profile = expected_path.stem
        expected = load_record_file(expected_path, require_sorted=True)
        archetype_id = resolve_profile_archetype_id(profile, archetypes_dir)
        archetype_doc = _load_archetype_json(archetype_id, archetypes_dir)
        actual = normalize_archetype_record(archetype_doc)
        result = compare_records(profile, expected, actual, deviations)
        if not result.ok:
            all_ok = False
        profile_devs = {d.key for d in deviations if d.profile == profile}
        for acc in result.accepted_deviations:
            if acc.key in profile_devs:
                used_deviations.add((profile, acc.key))
            else:
                used_deviations.add(("*", acc.key))
        report = result.to_dict()
        report["archetype"] = archetype_id
        profile_reports.append(report)

    for dev in deviations:
        if (dev.profile, dev.key) not in used_deviations:
            # Avoid double-reporting if a stale_deviation or deviation_drifted failure already flagged it.
            already_failed = any(
                (dev.profile in ("*", rep["profile"]))
                and any(f["key"] == dev.key for f in rep["failures"])
                for rep in profile_reports
            )
            if not already_failed:
                orphan_errors.append(
                    f"{deviations_file}:{dev.line_number}: unused deviation ({dev.profile!r}, {dev.key!r})"
                )
                all_ok = False

    return {
        "schema": "dev.xenoid.oracle-check/v1",
        "ok": all_ok,
        "profilesChecked": len(profile_reports),
        "deviationsLoaded": len(deviations),
        "orphanErrors": orphan_errors,
        "profiles": profile_reports,
    }


def _print_compare_human(result: CompareResult) -> None:
    verdict = "PASS" if result.ok else "FAIL"
    print(
        f"oracle compare [{result.profile}]: {verdict} "
        f"(matched={len(result.matched)}, "
        f"accepted_deviations={len(result.accepted_deviations)}, "
        f"failures={len(result.failures)})"
    )
    for item in result.accepted_deviations:
        print(
            f"  [accepted_deviation] {item.key}: hardware={item.expected!r} "
            f"xenoid={item.actual!r} ({item.reason})"
        )
    for item in result.failures:
        if item.status == "stale_deviation":
            print(
                f"  [FAIL stale_deviation] {item.key}: actual matches expected {item.expected!r}; "
                f"remove obsolete deviation (documented={item.deviation_value!r})"
            )
        elif item.status == "deviation_drifted":
            print(
                f"  [FAIL deviation_drifted] {item.key}: expected={item.expected!r} "
                f"documented={item.deviation_value!r} actual={item.actual!r}"
            )
        elif item.status == "missing_key":
            print(f"  [FAIL missing_key] {item.key}: expected={item.expected!r} missing from actual")
        elif item.status == "extra_key":
            print(f"  [FAIL extra_key] {item.key}: unexpected actual={item.actual!r}")
        else:
            print(f"  [FAIL mismatch] {item.key}: expected={item.expected!r} actual={item.actual!r}")


def _cmd_check(args: argparse.Namespace) -> int:
    report = run_check(
        expected_dir=Path(args.expected_dir),
        deviations_file=Path(args.deviations),
        archetypes_dir=Path(args.archetypes_dir),
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for item in report["profiles"]:
            verdict = "PASS" if item["ok"] else "FAIL"
            print(
                f"  {item['profile']} ({item['archetype']}): {verdict} "
                f"[matched={item['matchedCount']} "
                f"deviations={item['acceptedDeviationCount']} "
                f"failures={item['failureCount']}]"
            )
            for fail in item["failures"]:
                print(
                    f"    FAIL {fail['status']} {fail['key']}: "
                    f"expected={fail.get('expected')!r} actual={fail.get('actual')!r}"
                )
        for err in report["orphanErrors"]:
            print(f"  FAIL {err}")
        print(
            f"oracle check: {'PASS' if report['ok'] else 'FAIL'} "
            f"({report['profilesChecked']} profiles, {report['deviationsLoaded']} deviations)"
        )
    return 0 if report["ok"] else 1


def _cmd_compare(args: argparse.Namespace) -> int:
    expected = load_record_file(Path(args.expected), require_sorted=True)
    actual = _load_actual_input(Path(args.actual))
    deviations = load_deviations_file(Path(args.deviations)) if args.deviations else ()
    result = compare_records(args.profile, expected, actual, deviations)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        _print_compare_human(result)
    return 0 if result.ok else 1


def _cmd_record(args: argparse.Namespace) -> int:
    if not args.archetype and not args.probe_json:
        raise OracleFormatError("record requires --archetype ID and/or --probe-json FILE")

    comments: list[str] = ["SPDX-License-Identifier: GPL-3.0-or-later"]
    probe_doc: Optional[Mapping[str, Any]] = None
    if args.probe_json:
        probe_path = Path(args.probe_json)
        parsed = json.loads(probe_path.read_text(encoding="utf-8"))
        if not isinstance(parsed, Mapping):
            raise OracleFormatError(f"{probe_path}: expected JSON object")
        probe_doc = parsed

    if args.archetype:
        arch_doc = _load_archetype_json(args.archetype, Path(args.archetypes_dir))
        records = normalize_archetype_record(arch_doc, probe_json=probe_doc)
        comments.append(f"Recorded from archetype: {arch_doc.get('archetype', args.archetype)}")
    else:
        assert probe_doc is not None
        records = normalize_probe_json(probe_doc)
        comments.append(f"Recorded from probe schema: {probe_doc.get('schema')}")

    formatted = format_record(records, comments=comments)
    if args.out == "-":
        sys.stdout.write(formatted)
    else:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(formatted, encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Differential oracle harness for Xenoid archetypes and runtime probes."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_check = subparsers.add_parser(
        "check",
        help="Validate expected records, deviations.txt, and archetype coherence.",
    )
    p_check.add_argument("--expected-dir", default=str(DEFAULT_EXPECTED_DIR))
    p_check.add_argument("--deviations", default=str(DEFAULT_DEVIATIONS_FILE))
    p_check.add_argument("--archetypes-dir", default=str(DEFAULT_ARCHETYPES_DIR))
    p_check.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p_check.set_defaults(func=_cmd_check)

    p_compare = subparsers.add_parser(
        "compare",
        help="Compare an expected record file against an actual record or probe/archetype JSON.",
    )
    p_compare.add_argument("--profile", required=True, help="Profile name for deviation matching.")
    p_compare.add_argument("--expected", required=True, help="Expected record file (.txt).")
    p_compare.add_argument("--actual", required=True, help="Actual record (.txt) or archetype/probe (.json).")
    p_compare.add_argument("--deviations", default=None, help="Optional deviations.txt file.")
    p_compare.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p_compare.set_defaults(func=_cmd_compare)

    p_record = subparsers.add_parser(
        "record",
        help="Normalize an archetype and/or probe JSON into a sorted @ key: value record file.",
    )
    p_record.add_argument("--archetype", default=None, help="Archetype ID or alias (e.g. pixel-6-pro).")
    p_record.add_argument("--probe-json", default=None, help="Runtime probe JSON file.")
    p_record.add_argument("--archetypes-dir", default=str(DEFAULT_ARCHETYPES_DIR))
    p_record.add_argument("--out", required=True, help="Output record path, or '-' for stdout.")
    p_record.set_defaults(func=_cmd_record)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OracleFormatError, OSError, json.JSONDecodeError) as exc:
        print(f"oracle error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
