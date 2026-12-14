#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Contract tests for the differential oracle harness (tests/oracle/)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE_DIR = ROOT / "tests" / "oracle"
ORACLE_SCRIPT = ORACLE_DIR / "oracle.py"

sys.path.insert(0, str(ORACLE_DIR))
import oracle  # noqa: E402


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def test_real_expected_profiles_and_deviations() -> None:
    report = oracle.run_check()
    require(report["ok"] is True, f"oracle check failed: {json.dumps(report, indent=2)}")
    require(report["profilesChecked"] == 3, f"expected 3 profiles, got {report['profilesChecked']}")
    require(not report["orphanErrors"], f"unexpected orphan errors: {report['orphanErrors']}")

    by_profile = {item["profile"]: item for item in report["profiles"]}
    require(
        set(by_profile) == {"pixel-6-pro-a13", "nothing-phone-1-a15", "pixel-6-pro-a16"},
        f"unexpected profiles: {sorted(by_profile)}",
    )

    # Pixel 6 Pro (A13 & A16) include keymint.strongbox deviation; Nothing Phone (1) does not.
    p6_a13_devs = {d["key"] for d in by_profile["pixel-6-pro-a13"]["acceptedDeviations"]}
    np1_devs = {d["key"] for d in by_profile["nothing-phone-1-a15"]["acceptedDeviations"]}
    p6_a16_devs = {d["key"] for d in by_profile["pixel-6-pro-a16"]["acceptedDeviations"]}
    require("keymint.strongbox" in p6_a13_devs, "pixel-6-pro-a13 should exercise keymint.strongbox deviation")
    require("keymint.strongbox" in p6_a16_devs, "pixel-6-pro-a16 should exercise keymint.strongbox deviation")
    require("keymint.strongbox" not in np1_devs, "nothing-phone-1-a15 must not deviate on keymint.strongbox")
    require(
        {
            "google.offline_seeded_fcm",
            "google.signature_model",
            "hal.camera_level",
            "hal.drm_mode",
            "keymint.execution",
            "storage.privileged_backing_fs",
        }.issubset(np1_devs),
        f"missing core runtime deviations on nothing-phone-1-a15: {np1_devs}",
    )

    # CLI check subprocess must exit 0 and emit valid JSON under --json.
    proc = subprocess.run(
        [sys.executable, str(ORACLE_SCRIPT), "check", "--json"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    require(proc.returncode == 0, f"oracle.py check failed: {proc.stderr or proc.stdout}")
    cli_doc = json.loads(proc.stdout)
    require(cli_doc["ok"] is True and cli_doc["profilesChecked"] == 3, f"bad CLI report: {cli_doc}")


def test_record_format_and_validation() -> None:
    sample = {
        "z.key": "last",
        "a.key": "first",
        "m.key": "mid:value",
    }
    text = oracle.format_record(sample, comments=("sample header",))
    require(text.endswith("@ __end__: ok\n"), "missing trailing sentinel")
    parsed = oracle.parse_record_text(text)
    require(parsed == sample, f"round-trip mismatch: {parsed}")
    require(list(parsed.keys()) == ["a.key", "m.key", "z.key"], "keys not sorted")

    bad_cases = [
        ("@ a.key: 1\n", "missing sentinel"),
        ("@ b.key: 2\n@ a.key: 1\n@ __end__: ok\n", "unsorted keys"),
        ("@ a.key: 1\n@ a.key: 2\n@ __end__: ok\n", "duplicate key"),
        ("@ a.key: 1\n@ __end__: ok\n@ b.key: 2\n", "record after sentinel"),
        ("@ a.key: 1\n@ __end__: bad\n", "bad sentinel value"),
        ("a.key: 1\n@ __end__: ok\n", "missing @ prefix"),
        ("@ broken_line_without_sep\n@ __end__: ok\n", "missing separator"),
    ]
    for payload, label in bad_cases:
        try:
            oracle.parse_record_text(payload)
        except oracle.OracleFormatError:
            pass
        else:
            raise AssertionError(f"parser accepted invalid record ({label})")

    try:
        oracle.format_record({"bad: key": "v"})
    except oracle.OracleFormatError:
        pass
    else:
        raise AssertionError("formatter accepted ': ' inside key")


def test_compare_all_outcomes_and_two_way_deviations() -> None:
    expected = {
        "android.api": "33",
        "keymint.execution": "hardware-tee",
        "keymint.strongbox": "supported",
        "storage.unprivileged_fs": "f2fs",
    }
    deviations = oracle.parse_deviations_text(
        "\n".join(
            [
                "# synthetic test deviations",
                "* | keymint.execution | software-ta-tee1 | software reference TA",
                "pixel-6-pro-a13 | keymint.strongbox | unsupported | no StrongBox hardware",
            ]
        )
    )

    # 1. Exact pass + accepted deviations (wildcard and profile-specific).
    actual_ok = {
        "android.api": "33",
        "keymint.execution": "software-ta-tee1",
        "keymint.strongbox": "unsupported",
        "storage.unprivileged_fs": "f2fs",
    }
    res_ok = oracle.compare_records("pixel-6-pro-a13", expected, actual_ok, deviations)
    require(res_ok.ok is True, f"expected pass, got {res_ok}")
    require(len(res_ok.matched) == 2, f"expected 2 matched keys, got {res_ok.matched}")
    require(
        {d.key for d in res_ok.accepted_deviations} == {"keymint.execution", "keymint.strongbox"},
        f"unexpected accepted deviations: {res_ok.accepted_deviations}",
    )

    # 2. Unrecorded mismatch -> FAIL (mismatch).
    actual_mismatch = dict(actual_ok, **{"storage.unprivileged_fs": "ext4"})
    res_mm = oracle.compare_records("pixel-6-pro-a13", expected, actual_mismatch, deviations)
    require(res_mm.ok is False, "unrecorded mismatch must fail")
    require(
        len(res_mm.failures) == 1 and res_mm.failures[0].status == "mismatch"
        and res_mm.failures[0].key == "storage.unprivileged_fs",
        f"unexpected mismatch failure: {res_mm.failures}",
    )

    # 3. Two-way check: listed in deviations AND actual == expected -> FAIL (stale_deviation)!
    actual_stale = dict(actual_ok, **{"keymint.strongbox": "supported"})
    res_stale = oracle.compare_records("pixel-6-pro-a13", expected, actual_stale, deviations)
    require(res_stale.ok is False, "stale deviation must fail two-way check")
    require(
        len(res_stale.failures) == 1
        and res_stale.failures[0].status == "stale_deviation"
        and res_stale.failures[0].key == "keymint.strongbox",
        f"expected stale_deviation for keymint.strongbox, got {res_stale.failures}",
    )

    # 4. Third-value drift: listed in deviations AND actual is neither expected nor xenoid_value -> FAIL (deviation_drifted)!
    actual_drifted = dict(actual_ok, **{"keymint.execution": "untrusted-emulated"})
    res_drift = oracle.compare_records("pixel-6-pro-a13", expected, actual_drifted, deviations)
    require(res_drift.ok is False, "drifted deviation must fail")
    require(
        len(res_drift.failures) == 1
        and res_drift.failures[0].status == "deviation_drifted"
        and res_drift.failures[0].key == "keymint.execution",
        f"expected deviation_drifted for keymint.execution, got {res_drift.failures}",
    )

    # 5. Missing and extra keys -> FAIL (missing_key, extra_key).
    actual_shape = dict(actual_ok)
    del actual_shape["android.api"]
    actual_shape["unexpected.key"] = "boom"
    res_shape = oracle.compare_records("pixel-6-pro-a13", expected, actual_shape, deviations)
    require(res_shape.ok is False, "missing/extra keys must fail")
    statuses = {f.key: f.status for f in res_shape.failures}
    require(
        statuses == {"android.api": "missing_key", "unexpected.key": "extra_key"},
        f"unexpected shape statuses: {statuses}",
    )


def _sample_filesystem_probe(*, uid_ord: int, uid_iso: int, fsid: str) -> dict[str, object]:
    def op(magic: str, *, blocks: int = 31250000, bfree: int = 12345, fsid_val: str = fsid) -> dict[str, object]:
        return {
            "return": 0,
            "errno": 0,
            "type": magic,
            "bsize": 4096,
            "blocks": blocks,
            "bfree": bfree,
            "bavail": bfree - 100,
            "files": 100000,
            "ffree": 90000,
            "namelen": 255,
            "flags": 1062,
            "fsid": fsid_val,
        }

    clean_dir = {
        "errno": 0,
        "complete": True,
        "entries": 24,
        "hidden": 0,
        "tailLeaks": 0,
        "libcErrno": 0,
        "libcHidden": 0,
    }
    mi_line = "42 1 8:0 / /data rw,nosuid - f2fs /dev/block/platform/14700000.ufs/by-name/userdata rw"
    mt_line = "/dev/block/platform/14700000.ufs/by-name/userdata /data f2fs rw,nosuid 0 0"
    return {
        "schema": oracle.FILESYSTEM_PROBE_SCHEMA,
        "ok": True,
        "ordinary": {
            "uid": uid_ord,
            "cryptoState": "encrypted",
            "cryptoType": "file",
            "controlPackageVisible": False,
            "controlPackageListed": False,
            "controlLauncherVisible": False,
            "data": {"path": "/data", "libc": op("0xf2f52010"), "raw": op("0xf2f52010")},
            "appData": {
                "path": "/data/user/0/org.example.probe/files",
                "libc": op("0xf2f52010"),
                "raw": op("0xf2f52010"),
                "rawFd": op("0xf2f52010"),
            },
            "system": {
                "path": "/system",
                "libc": op("0xef53", blocks=500000),
                "raw": op("0xef53", blocks=500000),
                "rawFd": op("0xef53", blocks=500000),
            },
            "mountinfoData": mi_line,
            "mountsData": mt_line,
            "directories": {"root": clean_dir, "sockets": clean_dir, "staging": clean_dir},
        },
        "isolated": {
            "ok": True,
            "native": {
                "uid": uid_iso,
                "cryptoState": "encrypted",
                "cryptoType": "file",
                "data": {"path": "/data", "libc": op("0xf2f52010"), "raw": op("0xf2f52010")},
                "mountinfoData": mi_line,
                "mountsData": mt_line,
                "directories": {"root": clean_dir, "sockets": clean_dir, "staging": clean_dir},
            },
        },
    }


def _sample_stealth_probe(*, uid_ord: int, uid_iso: int, android_id: str, duration_ms: int) -> dict[str, object]:
    clean_dir = {"errno": 0, "complete": True, "entries": 19, "hidden": 0, "tailLeaks": 0, "libcErrno": 0, "libcHidden": 0}
    ident = {
        "ro.hardware": "raven",
        "ro.board.platform": "gs101",
        "ro.product.brand": "google",
        "ro.product.manufacturer": "Google",
        "ro.product.model": "Pixel 6 Pro",
        "ro.product.device": "raven",
        "ro.product.name": "raven",
        "ro.build.fingerprint": "google/raven/raven:13/TP1A.221005.002/9012097:user/release-keys",
        "ro.build.type": "user",
        "ro.build.tags": "release-keys",
        "ro.debuggable": "0",
        "ro.crypto.state": "encrypted",
        "ro.crypto.type": "file",
    }
    egl = {
        "ok": True,
        "drawReadbackOk": True,
        "eglExtensionsForbidden": False,
        "forbiddenExtensions": [],
        "glVendor": "ARM",
        "glRenderer": "Mali-G78",
        "procGlVendor": "ARM",
        "procGlRenderer": "Mali-G78",
    }
    vk = {
        "ok": True,
        "multiFailures": [],
        "vendorId": 0x13B5,
        "procVendorId": 0x13B5,
        "props2VendorId": 0x13B5,
        "deviceName": "Mali-G78",
        "procDeviceName": "Mali-G78",
        "props2DeviceName": "Mali-G78",
    }
    props = {
        "enumeratedCount": 320,
        "leakedCount": 0,
        "hiddenVisible": [],
        "areasRead": 12,
        "readerMismatches": [],
        "rawAreaLeaks": [],
        "identity": ident,
    }
    statx_items = [{"path": "/sbin/su", "rawErrno": 2, "libcErrno": 2}]
    total_12g = 12 * (1024 ** 3)
    return {
        "schema": oracle.STEALTH_PROBE_SCHEMA,
        "case": "all",
        "ok": True,
        "durationMs": duration_ms,
        "ordinary": {
            "native": {
                "uid": uid_ord,
                "pid": 1234,
                "durationMs": duration_ms,
                "directories": {"root": clean_dir, "sockets": clean_dir},
                "statxHidden": statx_items,
                "kernelAndSelinux": {
                    "selinuxEnforceOpenErrno": 13,
                    "selinuxEnforceAccessRErrno": 13,
                    "selinuxEnforceStatx": {"rawErrno": 0, "libcErrno": 0},
                    "attrCurrent": "u:r:untrusted_app:s0:c100,c256",
                    "selinuxXattrErrno": 0,
                    "selinuxXattrValue": "u:r:untrusted_app:s0:c100,c256",
                    "unameMachine": "aarch64",
                    "unameRelease": "5.10.107-android13-4-00001-g6f2c7c7f0f0e-ab9012097",
                },
                "accessExtended": {"ok": True, "stressIterations": 120},
                "processCoherence": {"ok": True},
                "properties": props,
                "identityExtended": {"ok": True, "realtimeEpoch": 1760000000},
                "eglGles": egl,
                "vulkan": vk,
                "batterySysfs": {"technologyErrno": 0, "technology": "Li-ion", "capacity": 83, "voltageNowUv": 4100000},
            },
            "packages": {
                "controlPackageNameNotFound": True,
                "controlPackageVisible": False,
                "controlPackageListed": False,
                "controlLauncherVisible": False,
            },
            "webView": {"ok": True},
            "getprop": {"exitCode": 0, "lineCount": 350, "leakedCount": 0},
            "javaIdentity": {
                "brand": "google",
                "manufacturer": "Google",
                "model": "Pixel 6 Pro",
                "device": "raven",
                "hardware": "raven",
                "fingerprint": ident["ro.build.fingerprint"],
                "androidId": android_id,
                "hasQpnpPon": False,
                "hasTouchscreen": True,
            },
            "accessibility": {"managerEnabled": False, "enabledServiceCount": 0, "secureSetting": ""},
            "battery": {"ok": True, "technology": "Li-ion", "level": 83, "voltageMv": 4100},
            "sensors": {"ok": True},
            "camera": {"ok": True, "hardwareLevel": 0, "isLimitedLevel": True, "isFullLevel": False},
            "fingerprint": {
                "featurePresent": True,
                "managerPresent": True,
                "hardwareDetected": True,
                "hasEnrolled": False,
                "biometricStrongStatus": 11,
            },
            "keystore": {"ok": True, "authRejected": True},
            "features": {"missing": [], "presentForbidden": []},
            "audio": {"ok": True},
            "gnss": {"ok": True},
            "telemetryAndImu": {
                "sample1": {
                    "rawSysinfo": {"errno": 0, "totalramBytes": total_12g, "freeramBytes": 3_500_000_000},
                    "libcSysinfo": {"errno": 0, "totalramBytes": total_12g, "freeramBytes": 3_500_000_000},
                    "meminfo": {"errno": 0, "memTotalKiB": total_12g // 1024, "memFreeKiB": 3_500_000_000 // 1024},
                }
            },
        },
        "isolated": {
            "ok": True,
            "controlPackageVisible": False,
            "controlLauncherVisible": False,
            "native": {
                "uid": uid_iso,
                "pid": 5678,
                "directories": {"root": clean_dir, "sockets": clean_dir},
                "statxHidden": statx_items,
                "kernelAndSelinux": {
                    "selinuxEnforceOpenErrno": 13,
                    "selinuxEnforceAccessRErrno": 13,
                    "selinuxEnforceStatx": {"rawErrno": 0, "libcErrno": 0},
                    "attrCurrent": "u:r:isolated_app:s0:c200,c256",
                    "selinuxXattrErrno": 0,
                    "selinuxXattrValue": "u:r:isolated_app:s0:c200,c256",
                },
                "accessExtended": {"ok": True, "stressIterations": 0},
                "processCoherence": {"ok": True},
                "properties": props,
                "identityExtended": {"ok": True},
            },
            "graphics": {"eglGles": egl, "vulkan": vk},
        },
    }


def test_probe_json_normalization_determinism_and_regression_detection() -> None:
    # Filesystem probe: changing volatile UID/fsid must yield identical records.
    fs_a = _sample_filesystem_probe(uid_ord=10101, uid_iso=99001, fsid="1122334455667788")
    fs_b = _sample_filesystem_probe(uid_ord=10255, uid_iso=99088, fsid="aabbccddeeff0011")
    norm_fs_a = oracle.normalize_probe_json(fs_a)
    norm_fs_b = oracle.normalize_probe_json(fs_b)
    require(norm_fs_a == norm_fs_b, f"volatile filesystem fields leaked into record: {norm_fs_a} vs {norm_fs_b}")
    require(norm_fs_a["probe.fs.data_magic"] == "0xf2f52010", "expected f2fs magic")
    require(norm_fs_a["probe.fs.data_libc_raw_parity"] == "match", "expected libc/raw parity")
    require(norm_fs_a["probe.fs.data_isolated_parity"] == "match", "expected isolated parity")
    require(norm_fs_a["probe.fs.data_fsid_parity"] == "match", "expected fsid parity")
    require(norm_fs_a["probe.uid.isolated_distinct"] == "true", "expected distinct isolated UID")

    # Mutating raw syscall magic breaks libc/raw and isolated parity.
    fs_broken = copy.deepcopy(fs_a)
    fs_broken["ordinary"]["data"]["raw"]["type"] = "0xef53"  # type: ignore[index]
    norm_fs_broken = oracle.normalize_probe_json(fs_broken)
    require(norm_fs_broken["probe.fs.data_libc_raw_parity"] == "mismatch", "failed to detect libc/raw fs magic drift")
    require(norm_fs_broken["probe.fs.data_isolated_parity"] == "mismatch", "failed to detect isolated fs magic drift")

    # Stealth probe: changing volatile UID/androidId/duration must yield identical records.
    st_a = _sample_stealth_probe(uid_ord=10101, uid_iso=99001, android_id="0123456789abcdef", duration_ms=1500)
    st_b = _sample_stealth_probe(uid_ord=10444, uid_iso=99123, android_id="fedcba9876543210", duration_ms=4200)
    norm_st_a = oracle.normalize_probe_json(st_a)
    norm_st_b = oracle.normalize_probe_json(st_b)
    require(norm_st_a == norm_st_b, f"volatile stealth fields leaked into record: {norm_st_a} vs {norm_st_b}")
    require(norm_st_a["probe.props.isolated_parity"] == "match", "expected property isolated parity")
    require(norm_st_a["probe.props.java_native_parity"] == "match", "expected java/native parity")
    require(norm_st_a["probe.gpu.gles_coherence"] == "match", "expected GLES coherence")
    require(norm_st_a["probe.gpu.vk_coherence"] == "match", "expected Vulkan coherence")
    require(norm_st_a["probe.telemetry.sysinfo_libc_raw_parity"] == "match", "expected sysinfo parity")
    require(norm_st_a["probe.kernel.uname_major_minor"] == "5.10", "expected normalized kernel major.minor")

    # Mutating isolated property breaks probe.props.isolated_parity.
    st_broken = copy.deepcopy(st_a)
    st_broken["isolated"]["native"]["properties"] = copy.deepcopy(st_a["isolated"]["native"]["properties"])  # type: ignore[index]
    st_broken["isolated"]["native"]["properties"]["identity"]["ro.hardware"] = "ranchu"  # type: ignore[index]
    norm_st_broken = oracle.normalize_probe_json(st_broken)
    require(norm_st_broken["probe.props.isolated_parity"] == "mismatch", "failed to detect isolated property drift")


def test_cli_record_and_compare_subcommands() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-oracle-test-") as tmp:
        tmp_dir = Path(tmp)
        actual_path = tmp_dir / "actual-p6.txt"
        rec_proc = subprocess.run(
            [
                sys.executable,
                str(ORACLE_SCRIPT),
                "record",
                "--archetype",
                "pixel-6-pro",
                "--out",
                str(actual_path),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        require(rec_proc.returncode == 0, f"oracle.py record failed: {rec_proc.stderr}")
        require(actual_path.is_file(), "record output file missing")

        # Compare against expected WITH deviations.txt -> PASS (exit 0).
        cmp_ok = subprocess.run(
            [
                sys.executable,
                str(ORACLE_SCRIPT),
                "compare",
                "--profile",
                "pixel-6-pro-a13",
                "--expected",
                str(ORACLE_DIR / "expected" / "pixel-6-pro-a13.txt"),
                "--actual",
                str(actual_path),
                "--deviations",
                str(ORACLE_DIR / "deviations.txt"),
                "--json",
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        require(cmp_ok.returncode == 0, f"oracle.py compare failed: {cmp_ok.stderr or cmp_ok.stdout}")
        cmp_doc = json.loads(cmp_ok.stdout)
        require(cmp_doc["ok"] is True and cmp_doc["acceptedDeviationCount"] == 7, f"unexpected compare doc: {cmp_doc}")

        # Compare WITHOUT deviations.txt -> FAIL (exit 1) because Xenoid differs from physical hardware.
        cmp_no_dev = subprocess.run(
            [
                sys.executable,
                str(ORACLE_SCRIPT),
                "compare",
                "--profile",
                "pixel-6-pro-a13",
                "--expected",
                str(ORACLE_DIR / "expected" / "pixel-6-pro-a13.txt"),
                "--actual",
                str(actual_path),
                "--json",
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        require(cmp_no_dev.returncode == 1, f"expected exit 1 without deviations, got {cmp_no_dev.returncode}")

        # Record probe JSON and compare against itself.
        probe_json = tmp_dir / "fs-probe.json"
        probe_txt = tmp_dir / "fs-probe.txt"
        probe_json.write_text(
            json.dumps(_sample_filesystem_probe(uid_ord=10100, uid_iso=99001, fsid="1234567890abcdef")),
            encoding="utf-8",
        )
        rec_probe = subprocess.run(
            [sys.executable, str(ORACLE_SCRIPT), "record", "--probe-json", str(probe_json), "--out", str(probe_txt)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        require(rec_probe.returncode == 0, f"probe record failed: {rec_probe.stderr}")
        cmp_probe = subprocess.run(
            [
                sys.executable,
                str(ORACLE_SCRIPT),
                "compare",
                "--profile",
                "pixel-6-pro-a13",
                "--expected",
                str(probe_txt),
                "--actual",
                str(probe_json),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        require(cmp_probe.returncode == 0, f"probe json auto-compare failed: {cmp_probe.stderr or cmp_probe.stdout}")


def main() -> int:
    test_real_expected_profiles_and_deviations()
    test_record_format_and_validation()
    test_compare_all_outcomes_and_two_way_deviations()
    test_probe_json_normalization_determinism_and_regression_detection()
    test_cli_record_and_compare_subcommands()
    print(json.dumps({"contract": "oracle-harness", "ok": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
