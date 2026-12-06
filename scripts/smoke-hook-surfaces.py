#!/usr/bin/env python3
"""Behavioral gate for the production sensor catalog and scalar events."""
from __future__ import annotations

import ctypes
import json
import math
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

IMU_PROBE = r'''
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <thread>
#include "xenoid_imu.h"

int main() {
    constexpr int64_t now = 1000000000;
    constexpr float acc = 0.00239563f, gyro = 0.00122173f;
    xenoid_touch_impulse shared{};
    xenoid_touch_sample touch{};
    assert(!xenoid_touch_read(nullptr, now, &touch));
    assert(!xenoid_touch_read(&shared, now, &touch));
    xenoid_touch_publish(&shared, {now, -0.25f, 0.25f, XENOID_TAP_IMPULSE});
    assert(!xenoid_touch_read(&shared, now - 1, &touch));
    assert(xenoid_touch_read(&shared, now + XENOID_TOUCH_WINDOW_NS, &touch));
    assert(touch.x_norm == -0.25f && touch.y_norm == 0.25f && touch.amplitude == 0.14f);
    assert(!xenoid_touch_read(&shared, now + XENOID_TOUCH_WINDOW_NS + 1, &touch));
    xenoid::ImuSampler idle, tapped, noTouch, stale;
    const auto a = idle.sample(nullptr, now + 40000000, acc, gyro);
    const auto b = tapped.sample(&shared, now + 40000000, acc, gyro);
    const auto c = noTouch.sample(nullptr, now + 400000000, acc, gyro);
    const auto d = stale.sample(&shared, now + 400000000, acc, gyro);
    assert(std::abs(a.linear.z - b.linear.z) > 0.075f);
    assert(std::abs(a.gyro.x - b.gyro.x) > 0.018f);
    assert(std::abs(a.rotation.x - b.rotation.x) > 0.0003f);
    assert(c.linear.z == d.linear.z && c.gyro.x == d.gyro.x && c.rotation.x == d.rotation.x);
    assert(std::abs(b.rotation.x * b.rotation.x + b.rotation.y * b.rotation.y +
                    b.rotation.z * b.rotation.z + b.rotationW * b.rotationW - 1.f) < 1e-6);
    xenoid_touch_publish(&shared, {now, 0.f, 0.f, XENOID_TAP_IMPULSE});
    xenoid::ImuSampler centered, quiet;
    assert(std::abs(centered.sample(&shared, now + 40000000, acc, gyro).gyro.x -
                    quiet.sample(nullptr, now + 40000000, acc, gyro).gyro.x) > 0.007f);

    xenoid::ImuSampler noise;
    double accelSquares = 0, gyroSquares = 0;
    for (unsigned i = 0; i < 4096; i++) {
        const auto& s = noise.sample(nullptr, now + i, acc, gyro);
        accelSquares += std::pow(s.linear.x - 0.013f * std::sin(6.283185307179586 * 0.8 * (now + i) * 1e-9), 2);
        gyroSquares += std::pow(s.gyro.x - 0.0014f * std::sin(6.283185307179586 * 0.8 * (now + i) * 1e-9), 2);
    }
    assert(std::abs(std::sqrt(accelSquares / 4096) / acc - 1) < 0.06);
    assert(std::abs(std::sqrt(gyroSquares / 4096) / gyro - 1) < 0.06);

    // Pretend the writer is interrupted halfway through one publication.
    __atomic_store_n(&shared.seq, 3, __ATOMIC_SEQ_CST);
    assert(!xenoid_touch_read(&shared, now, &touch));
    xenoid_touch_publish(&shared, {now, -0.25f, 0.25f, XENOID_TAP_IMPULSE});
    std::atomic<bool> start{false};
    std::thread writer([&] {
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
        for (unsigned i = 0; i < 60000; i++) {
            if (i & 1) xenoid_touch_publish(&shared, {now, -0.25f, 0.25f, XENOID_TAP_IMPULSE});
            else xenoid_touch_publish(&shared, {now + 1, 0.5f, -0.5f, XENOID_SWIPE_IMPULSE});
        }
    });
    start.store(true, std::memory_order_release);
    for (unsigned i = 0; i < 60000; i++) {
        if (!xenoid_touch_read(&shared, now + 1, &touch)) continue;
        if (touch.boot_ns == now) {
            assert(touch.amplitude == 0.14f && touch.x_norm == -0.25f && touch.y_norm == 0.25f);
        } else {
            assert(touch.boot_ns == now + 1 && touch.amplitude == 0.09f &&
                   touch.x_norm == 0.5f && touch.y_norm == -0.5f);
        }
    }
    writer.join();
    puts("imu_samples=ok");
}
'''


def imu_checks() -> tuple[dict[str, bool], str]:
    source = ROOT / "native/xenoid-sensorshal"
    with tempfile.TemporaryDirectory(prefix="xenoid-imu-") as temporary:
        output = pathlib.Path(temporary) / "imu"
        compiler = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
        if not compiler:
            return {"imu_impulse_and_noise": False}, "host C++ compiler not found"
        compile_result = subprocess.run(
            [compiler, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
             "-x", "c++", "-I", str(source), "-o", str(output), "-"],
            input=IMU_PROBE, text=True, capture_output=True, timeout=5,
        )
        if compile_result.returncode:
            return {"imu_impulse_and_noise": False}, compile_result.stderr
        run = subprocess.run([str(output)], cwd=temporary, text=True, capture_output=True, timeout=5)
    return {"imu_impulse_and_noise": run.returncode == 0 and run.stdout == "imu_samples=ok\n"}, run.stderr


def driver_impulse_checks() -> tuple[dict[str, bool], str]:
    # The input translation unit uses Linux uinput headers. On a Linux host
    # drive its real tap/swipe code with a regular file as the event sink.
    driver = ROOT / "native/xenoid-input"
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        return {"driver_touch_impulses": False}, "host C compiler not found"
    probe = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <time.h>
static int fixture_gettime(clockid_t, struct timespec *);
static int fixture_nanosleep(clockid_t, int, const struct timespec*, struct timespec*);
#define clock_gettime fixture_gettime
#define clock_nanosleep fixture_nanosleep
#define main xenoid_input_program
#include "xenoid_input.c"
#undef main
#undef clock_gettime
#undef clock_nanosleep

static uint64_t fixture_ns = 1000000000;
static int fixture_gettime(clockid_t clock, struct timespec *time) {
    assert(clock == CLOCK_BOOTTIME || clock == CLOCK_MONOTONIC);
    time->tv_sec = fixture_ns / 1000000000;
    time->tv_nsec = fixture_ns % 1000000000;
    return 0;
}
static int fixture_nanosleep(clockid_t clock, int flags, const struct timespec *deadline,
                             struct timespec *remaining) {
    assert(clock == CLOCK_MONOTONIC && flags == TIMER_ABSTIME);
    (void)remaining;
    fixture_ns = (uint64_t)deadline->tv_sec * UINT64_C(1000000000) + deadline->tv_nsec;
    return 0;
}

static int64_t now_ns(void) {
    struct timespec time;
    assert(fixture_gettime(CLOCK_BOOTTIME, &time) == 0);
    return (int64_t)time.tv_sec * INT64_C(1000000000) + time.tv_nsec;
}

int main(void) {
    struct xenoid_touch_impulse state = {0};
    struct xenoid_touch_sample sample;
    g_touch_impulse = &state;
    FILE *sink = tmpfile();
    FILE *result = tmpfile();
    assert(sink && result);
    int64_t before = now_ns();
    assert(tap(fileno(sink), result, 360, 2340) == 0);
    assert(xenoid_touch_read(&state, now_ns(), &sample));
    assert(sample.boot_ns >= before && sample.amplitude == 0.14f &&
           sample.x_norm == -0.25f && sample.y_norm == 0.25f);
    uint64_t seq = __atomic_load_n(&state.seq, __ATOMIC_SEQ_CST);
    before = now_ns();
    assert(swipe(fileno(sink), result, 1080, 780, 720, 1560, 18) == 0);
    assert(xenoid_touch_read(&state, now_ns(), &sample));
    assert(sample.boot_ns >= before && sample.amplitude == 0.09f &&
           sample.x_norm == 0.25f && sample.y_norm == -0.25f);
    assert(__atomic_load_n(&state.seq, __ATOMIC_SEQ_CST) == seq + 2);
    assert(tap(fileno(sink), result, -1, 0) == 64);
    assert(swipe(-1, result, 0, 0, 100, 100, 18) != 0);
    assert(__atomic_load_n(&state.seq, __ATOMIC_SEQ_CST) == seq + 2);
    fclose(sink);
    fclose(result);
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="xenoid-input-impulse-") as temporary:
        output = pathlib.Path(temporary) / "input"
        build = subprocess.run(
            [compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c",
             "-I", str(driver), "-o", str(output), "-"],
            input=probe, text=True, capture_output=True, timeout=5,
        )
        if build.returncode:
            return {"driver_touch_impulses": False}, build.stderr
        run = subprocess.run([str(output)], cwd=temporary, text=True, capture_output=True, timeout=5)
    return {"driver_touch_impulses": run.returncode == 0}, run.stderr

sensor_profile = json.loads(
    (ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text()
)["sensors"]


class SensorSpec(ctypes.Structure):
    _fields_ = [
        ("handle", ctypes.c_int32),
        ("type", ctypes.c_int32),
        ("type_string", ctypes.c_char_p),
        ("name", ctypes.c_char_p),
        ("vendor", ctypes.c_char_p),
        ("version", ctypes.c_int32),
        ("maximum_range", ctypes.c_float),
        ("resolution", ctypes.c_float),
        ("power_ma", ctypes.c_float),
        ("minimum_delay_us", ctypes.c_int32),
        ("maximum_delay_us", ctypes.c_int32),
        ("flags", ctypes.c_int32),
    ]


def sensor_catalog_checks() -> tuple[dict[str, bool], str]:
    compiler = (
        shutil.which("c++")
        or shutil.which("clang++")
        or shutil.which("g++")
    )
    if compiler is None:
        return {"sensor_catalog_compiles": False}, "host C++ compiler not found"
    source = ROOT / "native/xenoid-sensorshal/sensor_catalog.cpp"
    with tempfile.TemporaryDirectory(prefix="xenoid-sensor-catalog-") as temporary:
        library = pathlib.Path(temporary) / (
            "libxenoid-sensors.dylib"
            if sys.platform == "darwin"
            else "libxenoid-sensors.so"
        )
        build = subprocess.run(
            [
                compiler,
                "-std=c++17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fPIC",
                "-dynamiclib" if sys.platform == "darwin" else "-shared",
                "-I",
                str(source.parent),
                str(source),
                "-o",
                str(library),
            ],
            text=True,
            capture_output=True,
        )
        if build.returncode != 0:
            return {
                "sensor_catalog_compiles": False
            }, f"{build.stdout}\n{build.stderr}".strip()
        native = ctypes.CDLL(str(library))
        catalog = native.xenoid_sensor_catalog
        catalog.argtypes = [ctypes.POINTER(ctypes.c_size_t)]
        catalog.restype = ctypes.POINTER(SensorSpec)
        scalar_sample = native.xenoid_sensor_scalar_sample
        scalar_sample.argtypes = [
            ctypes.c_int32,
            ctypes.c_double,
            ctypes.POINTER(ctypes.c_float),
        ]
        scalar_sample.restype = ctypes.c_int
        period_valid = native.xenoid_sensor_period_valid
        period_valid.argtypes = [
            ctypes.c_int32,
            ctypes.c_int32,
            ctypes.c_int64,
            ctypes.c_int64,
        ]
        period_valid.restype = ctypes.c_int

        count = ctypes.c_size_t()
        pointer = catalog(ctypes.byref(count))
        actual = [pointer[index] for index in range(count.value)]
        expected_by_handle = {sensor["handle"]: sensor for sensor in sensor_profile}
        actual_by_handle = {sensor.handle: sensor for sensor in actual}

        def matches(sensor: SensorSpec, expected: dict[str, object]) -> bool:
            exact = (
                sensor.handle == expected["handle"]
                and sensor.type == expected["type"]
                and sensor.type_string.decode() == expected["typeString"]
                and sensor.name.decode() == expected["name"]
                and sensor.vendor.decode() == expected["vendor"]
                and sensor.version == expected["version"]
                and sensor.minimum_delay_us == expected["minimumDelayUs"]
                and sensor.maximum_delay_us == expected["maximumDelayUs"]
                and sensor.flags == expected["flags"]
            )
            floats = (
                (sensor.maximum_range, expected["maximumRange"]),
                (sensor.resolution, expected["resolution"]),
                (sensor.power_ma, expected["powerMa"]),
            )
            return exact and all(
                math.isclose(
                    actual_value,
                    float(expected_value),
                    rel_tol=1e-5,
                    abs_tol=1e-7,
                )
                for actual_value, expected_value in floats
            )

        names = {sensor.name.decode() for sensor in actual}
        types = {sensor.type_string.decode() for sensor in actual}
        required_names = {
            "LSM6DSR Accelerometer",
            "LSM6DSR Gyroscope",
            "MMC56X3X Magnetometer",
            "TMD3719 Proximity",
            "TMD3719 Light",
            "ICP10101 Pressure",
            "VD6282 Rear Light Sensor",
        }
        forbidden_markers = (
            "LSM6DSO",
            "MMC5602",
            "TMD3725",
            "BMP380",
            "Significant Motion",
            "UWB",
            "Flicker",
            "Temperature",
            "Gesture",
        )
        raw_pairs = ((1, 7), (2, 8), (3, 9))
        characteristic = lambda sensor: (
            sensor.maximum_range,
            sensor.resolution,
            sensor.power_ma,
            sensor.minimum_delay_us,
            sensor.maximum_delay_us,
        )
        fusion_handles = (10, 11, 13, 14, 15, 16, 17, 18)
        rear_values: list[float] = []
        rear_sample_ok = True
        for seconds in (0.0, 1.0, 10.0):
            value = ctypes.c_float()
            rear_sample_ok = rear_sample_ok and (
                scalar_sample(65545, seconds, ctypes.byref(value)) == 0
            )
            rear_values.append(value.value)
        rear_maximum = expected_by_handle[19]["maximumRange"]
        checks = {
            "sensor_catalog_compiles": True,
            "sensor_catalog_matches_profile": (
                len(actual) == len(sensor_profile)
                and set(actual_by_handle) == set(expected_by_handle)
                and all(
                    matches(actual_by_handle[handle], expected)
                    for handle, expected in expected_by_handle.items()
                )
            ),
            "sensor_handles_unique": len(actual_by_handle) == len(actual),
            "sensor_required_names": required_names.issubset(names),
            "sensor_forbidden_claims_absent": (
                "android.sensor.significant_motion" not in types
                and not any(
                    marker.lower() in name.lower()
                    for name in names
                    for marker in forbidden_markers
                )
            ),
            "sensor_private_rear_identity": (
                actual_by_handle.get(19) is not None
                and actual_by_handle[19].type == 65545
                and actual_by_handle[19].type_string.decode()
                == "com.google.sensor.rear_light"
            ),
            "sensor_raw_characteristics_match": all(
                characteristic(actual_by_handle[calibrated])
                == characteristic(actual_by_handle[uncalibrated])
                for calibrated, uncalibrated in raw_pairs
            ),
            "sensor_fusion_identity": all(
                actual_by_handle[handle].name.decode().startswith("CHRE ")
                and actual_by_handle[handle].vendor.decode() == "Google LLC"
                for handle in fusion_handles
            ),
            "sensor_rear_event_is_bounded_scalar": (
                rear_sample_ok
                and len({round(value, 4) for value in rear_values}) > 1
                and all(0.0 <= value <= float(rear_maximum) for value in rear_values)
            ),
            "sensor_unknown_private_event_rejected": (
                scalar_sample(
                    65546, 1.0, ctypes.byref(ctypes.c_float())
                )
                != 0
            ),
            "sensor_batch_bounds": (
                period_valid(5000, 200000, 5_000_000, 0) == 1
                and period_valid(5000, 200000, 200_000_000, 0) == 1
                and period_valid(5000, 200000, 4_999_999, 0) == 0
                and period_valid(5000, 200000, 200_000_001, 0) == 0
                and period_valid(0, 0, 1, 0) == 1
                and period_valid(0, 0, 0, 0) == 0
                and period_valid(5000, 200000, 5_000_000, -1) == 0
            ),
        }
        return checks, ""


checks, sensor_error = sensor_catalog_checks()
imu, imu_error = imu_checks()
checks.update(imu)
driver_error = ""
if sys.platform == "linux":
    driver, driver_error = driver_impulse_checks()
    checks.update(driver)
missing = [key for key, value in checks.items() if not value]
print(
    json.dumps(
        {
            "ok": not missing,
            "missing": missing,
            "checks": checks,
            **({"sensorError": sensor_error} if sensor_error else {}),
            **({"imuError": imu_error} if imu_error else {}),
            **({"driverError": driver_error} if driver_error else {}),
        },
        indent=2,
        sort_keys=True,
    )
)
raise SystemExit(0 if not missing else 1)
