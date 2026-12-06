#!/usr/bin/env python3
from __future__ import annotations

import ctypes
import fcntl
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILE = json.loads(
    (ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text()
)["battery"]
SOURCE = ROOT / "native/xenoid-hide/xenoid_power_supply.c"
INCLUDE = SOURCE.parent
FILE_COUNT = 15
VALUE_MAX = 768


class BatteryProfile(ctypes.Structure):
    _fields_ = [
        ("level", ctypes.c_long),
        ("scale", ctypes.c_long),
        ("voltage_mv", ctypes.c_long),
        ("temperature_deci_c", ctypes.c_long),
        ("status", ctypes.c_long),
        ("plugged", ctypes.c_long),
        ("health", ctypes.c_long),
        ("present", ctypes.c_long),
        ("technology", ctypes.c_char_p),
        ("capacity_mah", ctypes.c_long),
        ("minimum_capacity_mah", ctypes.c_long),
        ("charge_full_design_uah", ctypes.c_long),
        ("charge_full_uah", ctypes.c_long),
        ("charge_counter_uah", ctypes.c_long),
        ("current_ua", ctypes.c_long),
    ]


class BatteryFile(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("value", ctypes.c_char * VALUE_MAX),
    ]


def native_profile(**overrides: int | str) -> BatteryProfile:
    values: dict[str, int | str] = {
        "level": PROFILE["level"],
        "scale": PROFILE["scale"],
        "voltage": PROFILE["voltage"],
        "temperature": PROFILE["temperature"],
        "status": PROFILE["status"],
        "plugged": PROFILE["plugged"],
        "health": PROFILE["health"],
        "present": PROFILE["present"],
        "technology": PROFILE["technology"],
        "capacityMah": PROFILE["capacityMah"],
        "minimumCapacityMah": PROFILE["minimumCapacityMah"],
        "chargeFullDesignUah": PROFILE["chargeFullDesignUah"],
        "chargeFullUah": PROFILE["chargeFullUah"],
        "chargeCounterUah": PROFILE["chargeCounterUah"],
    }
    values.update(overrides)
    return BatteryProfile(
        int(values["level"]),
        int(values["scale"]),
        int(values["voltage"]),
        int(values["temperature"]),
        int(values["status"]),
        int(values["plugged"]),
        int(values["health"]),
        int(values["present"]),
        str(values["technology"]).encode(),
        int(values["capacityMah"]),
        int(values["minimumCapacityMah"]),
        int(values["chargeFullDesignUah"]),
        int(values["chargeFullUah"]),
        int(values["chargeCounterUah"]),
        int(values.get("currentUa", 0)),
    )


class BatterySample(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_int) for name, _ in BatteryProfile._fields_
        if name not in {"scale", "technology", "capacity_mah", "minimum_capacity_mah"}
    ]


REFRESH_PROBE = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <time.h>
#if defined(__APPLE__)
#include <sys/mount.h>
#define CLOCK_BOOTTIME CLOCK_MONOTONIC_RAW
#define MS_BIND 4096
#define MS_REC 16384
#define MS_PRIVATE (1U << 18)
#define MNT_DETACH MNT_FORCE
#endif

static int checked_clock_gettime(clockid_t id, struct timespec *tp);
static int mount_called(const char *, const char *, const char *, unsigned long, const void *);
static int umount_called(const char *, int);
#define clock_gettime checked_clock_gettime
#define mount mount_called
#define umount2 umount_called
#include "xenoid_overlay.c"
#undef clock_gettime
#undef mount
#undef umount2

static int checked_clock_gettime(clockid_t id, struct timespec *tp) {
    assert(id == CLOCK_BOOTTIME);
    tp->tv_sec = 1080;
    tp->tv_nsec = 0;
    return 0;
}
static int mount_called(const char *s, const char *t, const char *f,
                        unsigned long flags, const void *data) {
    (void)s; (void)t; (void)f; (void)flags; (void)data;
    abort();
}
static int umount_called(const char *t, int flags) {
    (void)t; (void)flags;
    abort();
}
'''


def refresh_checks(compiler: str) -> tuple[dict[str, bool], str]:
    # Exercise the production command against local staging files, never the
    # running VM or real kernel parameters. Refresh must not mount anything.
    with tempfile.TemporaryDirectory(prefix="xenoid-refresh-") as temporary:
        directory = pathlib.Path(temporary)
        stage = directory / "overlay.d"
        stage.mkdir()
        battery = directory / "battery"
        battery.touch()
        temperature = stage / "thermal_zone0_temp"
        temperature.write_text("32000\n", encoding="ascii")
        proc_meminfo = directory / "meminfo"
        proc_meminfo.write_text("MemTotal: 12582912 kB\nMemFree: 3400000 kB\nCached: 3000000 kB\n")
        source = (INCLUDE / "xenoid_overlay.c").read_text(encoding="utf-8")
        # Only rebind fixed paths in the in-memory compilation unit. On macOS
        # the host probe also substitutes the five-argument Linux mount ABI.
        if sys.platform == "darwin":
            source = source.replace('#include <sys/mount.h>', '')
            source = source.replace('#include <sys/sysmacros.h>', '')
        source = source.replace('"/proc/meminfo"', f'"{proc_meminfo}"')
        code = REFRESH_PROBE.replace('#include "xenoid_overlay.c"', source)
        executable = directory / "overlay"
        build = subprocess.run(
            [compiler, "-std=gnu11", "-O2", "-I", str(INCLUDE),
             f'-DOVERLAY_ROOT="{directory}"', f'-DXENOID_PROFILE_DIR="{directory}"',
             f'-DXENOID_TELEMETRY_BATTERY_PARAM="{battery}"',
             "-x", "c", "-", str(SOURCE), "-o", str(executable)],
            input=code, text=True, capture_output=True, timeout=5,
        )
        if build.returncode:
            return {"refresh_updates_samples_without_mounting": False}, build.stderr

        def run(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(executable), *args], cwd=directory, text=True,
                                  capture_output=True, timeout=2)

        direct = run("refresh-telemetry")
        direct_sample = battery.read_text().split()
        direct_temp = int(temperature.read_text())
        alternate = run("apply", "--refresh-telemetry")
        with (directory / ".overlay.lock").open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            battery.write_text("unchanged\n")
            busy = run("refresh-telemetry")
            preserved = battery.read_text() == "unchanged\n"
        return {
            "refresh_updates_samples_without_mounting": (
                direct.returncode == 0 and len(direct_sample) == 11 and int(direct_sample[0]) == 82
                and 31650 <= direct_temp <= 32350 and direct_temp != 32000
                and not (stage / "thermal_zone1_temp").exists()
            ),
            "refresh_only_option_equivalent": alternate.returncode == 0,
            "refresh_declines_overlap": busy.returncode != 0 and preserved,
        }, direct.stderr + alternate.stderr + busy.stderr


compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
if compiler is None:
    print(json.dumps({"ok": False, "error": "host C compiler not found"}))
    raise SystemExit(1)

refresh, refresh_error = refresh_checks(compiler)

with tempfile.TemporaryDirectory(prefix="xenoid-battery-smoke-") as temporary:
    library = pathlib.Path(temporary) / (
        "libxenoid-battery.dylib" if sys.platform == "darwin" else "libxenoid-battery.so"
    )
    shared_flag = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    build = subprocess.run(
        [
            compiler,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            shared_flag,
            "-I",
            str(INCLUDE),
            str(SOURCE),
            "-o",
            str(library),
        ],
        text=True,
        capture_output=True,
    )
    if build.returncode != 0:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "battery renderer compilation failed",
                    "stdout": build.stdout,
                    "stderr": build.stderr,
                },
                indent=2,
            )
        )
        raise SystemExit(1)

    renderer = ctypes.CDLL(str(library), use_errno=True)
    render = renderer.xenoid_render_battery_files
    render.argtypes = [
        ctypes.POINTER(BatteryProfile),
        ctypes.POINTER(BatteryFile),
        ctypes.c_size_t,
    ]
    render.restype = ctypes.c_int
    sample_battery = renderer.xenoid_sample_battery
    sample_battery.argtypes = [ctypes.POINTER(BatteryProfile), ctypes.c_ulonglong,
                               ctypes.c_uint, ctypes.POINTER(BatterySample)]
    sample_battery.restype = ctypes.c_int
    sample_thermal = renderer.xenoid_sample_thermal
    sample_thermal.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_long,
                                ctypes.c_ulonglong, ctypes.c_uint]
    sample_thermal.restype = ctypes.c_long
    files = (BatteryFile * FILE_COUNT)()
    canonical = native_profile()
    render_result = render(ctypes.byref(canonical), files, FILE_COUNT)
    rendered = {
        files[index].name.decode(): files[index].value.decode()
        for index in range(FILE_COUNT)
        if files[index].name
    }
    duration_down = (83 - 24) * 1080
    duration_up = (92 - 24) * 240
    seed = 3197627961
    checkpoints = (0, 1079, 1080, duration_down - 1, duration_down,
                   duration_down + 240, duration_down + duration_up - 1,
                   duration_down + duration_up, duration_down + duration_up + 1080)
    samples = []
    outputs = []
    for second in checkpoints:
        profile = native_profile()
        sampled = BatterySample()
        if sample_battery(ctypes.byref(profile), second, seed, ctypes.byref(sampled)):
            raise SystemExit("battery sampling failed")
        if render(ctypes.byref(profile), files, FILE_COUNT):
            raise SystemExit("sample could not be rendered")
        samples.append(sampled)
        outputs.append({file.name.decode(): file.value.decode().strip() for file in files})
    custom = native_profile(level=42, voltage=3900, temperature=321, status=2, plugged=4,
                            chargeCounterUah=2_101_260)
    custom_sample = BatterySample()
    custom_rc = sample_battery(ctypes.byref(custom), 30, seed, ctypes.byref(custom_sample))
    thermal = [sample_thermal(32000, 0, 320, second, seed) for second in range(0, 600, 30)]

required = {
    "capacity",
    "status",
    "health",
    "present",
    "temp",
    "voltage_now",
    "current_now",
    "technology",
    "capacity_level",
    "charge_full_design",
    "charge_full",
    "charge_counter",
    "type",
    "online",
    "uevent",
}
uevent = dict(
    line.split("=", 1)
    for line in rendered.get("uevent", "").splitlines()
    if "=" in line
)
invalid_state = native_profile(status=2, plugged=0)
invalid_units = native_profile(chargeFullDesignUah=PROFILE["chargeFullDesignUah"] // 1000)
scratch = (BatteryFile * FILE_COUNT)()
checks = {
    **refresh,
    "rendered": render_result == 0,
    "complete_directory": set(rendered) == required,
    "canonical_profile_leaf_units": (
        rendered.get("capacity") == f'{PROFILE["level"]}\n'
        and rendered.get("voltage_now") == f'{PROFILE["voltage"] * 1000}\n'
        and rendered.get("temp") == f'{PROFILE["temperature"]}\n'
    ),
    "status_mapping": rendered.get("status") == "Discharging\n",
    "health_mapping": rendered.get("health") == "Good\n",
    "technology_mapping": rendered.get("technology") == "Li-ion\n",
    "charge_full_design_microamp_hours": (
        rendered.get("charge_full_design") == "5003000\n"
    ),
    "charge_full_microamp_hours": rendered.get("charge_full") == "5003000\n",
    "charge_counter_microamp_hours": (
        rendered.get("charge_counter") == "4152490\n"
    ),
    "uevent_matches_leaf_values": (
        uevent.get("POWER_SUPPLY_CAPACITY") == rendered.get("capacity", "").strip()
        and uevent.get("POWER_SUPPLY_STATUS") == rendered.get("status", "").strip()
        and uevent.get("POWER_SUPPLY_HEALTH") == rendered.get("health", "").strip()
        and uevent.get("POWER_SUPPLY_CHARGE_FULL_DESIGN")
        == rendered.get("charge_full_design", "").strip()
        and uevent.get("POWER_SUPPLY_CHARGE_FULL")
        == rendered.get("charge_full", "").strip()
        and uevent.get("POWER_SUPPLY_CHARGE_COUNTER")
        == rendered.get("charge_counter", "").strip()
    ),
    "charge_and_discharge_turning_points": [
        (s.level, s.status, s.plugged) for s in samples
    ] == [(83, 3, 0), (83, 3, 0), (82, 3, 0), (25, 3, 0), (24, 2, 2),
          (25, 2, 2), (91, 2, 2), (92, 3, 0), (91, 3, 0)],
    "dynamic_power_units_and_sign": all(
        abs(s.voltage_mv - (3680 + 6 * s.level)) <= 12
        and 302 <= s.temperature_deci_c <= 328
        and int(leaf["voltage_now"]) == 1000 * s.voltage_mv
        and int(leaf["current_now"]) == s.current_ua
        and int(leaf["temp"]) == s.temperature_deci_c
        and int(leaf["charge_counter"]) == int(leaf["charge_full"]) * s.level // 100
        and f'POWER_SUPPLY_CURRENT_NOW={s.current_ua}' in leaf["uevent"].splitlines()
        and (-515000 <= s.current_ua <= -325000 if s.status == 3
             else 1730000 <= s.current_ua <= 1970000)
        for s, leaf in zip(samples, outputs)
    ),
    "nondefault_profile_seed_preserved": (
        custom_rc == 0 and custom_sample.level == 42 and custom_sample.plugged == 4
        and abs(custom_sample.voltage_mv - 3900) <= 12
        and abs(custom_sample.temperature_deci_c - 321) <= 13
    ),
    "thermal_millicelsius_drift": len(set(thermal)) > 2
    and all(31650 <= value <= 32350 for value in thermal)
    and sample_thermal(31000, 1, 320, 30, seed) == 32000,
    "explicit_thermal_baseline_retained": abs(
        sample_thermal(36000, 0, 320, 30, seed) - 36000
    ) <= 350,
    "rejects_inconsistent_plug_state": (
        render(ctypes.byref(invalid_state), scratch, FILE_COUNT) != 0
    ),
    "rejects_wrong_capacity_units": (
        render(ctypes.byref(invalid_units), scratch, FILE_COUNT) != 0
    ),
}
out = {"ok": all(checks.values()), "checks": checks, "rendered": rendered}
if refresh_error:
    out["refreshError"] = refresh_error
print(json.dumps(out, indent=2))
raise SystemExit(0 if out["ok"] else 1)
