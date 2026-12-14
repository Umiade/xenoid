#!/usr/bin/env python3
"""Runtime-free stealth coherence contract gate (Step 14).

Validates control-plane package hiding, branded init/RIL/property neutralization,
compiled property/path/graphics interposers, dynamic Tensor gs101 telemetry,
virtual HAL contracts, and full Pixel 6 Pro (raven) hardware-feature parity.
Executes existing focused host contracts rather than duplicating their logic.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "dev.xenoid.stealth-coherence/v1"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

REQUIRED_HARDWARE_FEATURES = frozenset({
    "android.hardware.camera",
    "android.hardware.camera.any",
    "android.hardware.camera.autofocus",
    "android.hardware.camera.flash",
    "android.hardware.camera.front",
    "android.hardware.fingerprint",
    "android.hardware.audio.output",
    "android.hardware.audio.low_latency",
    "android.hardware.microphone",
    "android.hardware.location",
    "android.hardware.location.gps",
    "android.hardware.location.network",
    "android.hardware.sensor.accelerometer",
    "android.hardware.sensor.barometer",
    "android.hardware.sensor.compass",
    "android.hardware.sensor.gyroscope",
    "android.hardware.sensor.light",
    "android.hardware.sensor.proximity",
    "android.hardware.sensor.stepcounter",
    "android.hardware.sensor.stepdetector",
})

REQUIRED_UNAVAILABLE_FEATURES = frozenset({
    "android.hardware.camera.level.full",
    "android.hardware.bluetooth",
    "android.hardware.bluetooth_le",
    "android.hardware.nfc",
    "android.hardware.uwb",
})

MUST_NOT_BE_UNAVAILABLE = frozenset({
    "android.hardware.camera.autofocus",
    "android.hardware.fingerprint",
    "android.hardware.audio.output",
    "android.hardware.audio.low_latency",
    "android.hardware.microphone",
    "android.hardware.location",
    "android.hardware.location.gps",
    "android.hardware.location.network",
})


class CoherenceFailure(AssertionError):
    """Actionable failure inside a single coherence check."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CoherenceFailure(message)


def _load_script_module(path: Path, module_name: str) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, path)
    _require(spec is not None and spec.loader is not None, f"cannot load module {path.name}")
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _run_subprocess(
    command: list[str],
    *,
    timeout: int = 30,
    cwd: Path = ROOT,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _run_host_script(relative_path: str, *extra_args: str, timeout: int = 45) -> dict[str, Any]:
    script = ROOT / relative_path
    _require(script.is_file(), f"missing host probe script: {relative_path}")
    started = time.monotonic()
    result = _run_subprocess([sys.executable, str(script), *extra_args], timeout=timeout)
    elapsed = round(time.monotonic() - started, 3)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if len(detail) > 600:
            detail = detail[-600:]
        raise CoherenceFailure(
            f"{relative_path} exited {result.returncode}: {detail or 'no output'}"
        )
    parsed: Any = None
    stdout = result.stdout.strip()
    if stdout:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            last_line = stdout.splitlines()[-1].strip()
            try:
                parsed = json.loads(last_line)
            except json.JSONDecodeError:
                parsed = None
    if isinstance(parsed, dict) and parsed.get("ok") is False:
        raise CoherenceFailure(f"{relative_path} reported ok=false: {parsed}")
    return {"script": relative_path, "durationSeconds": elapsed}


def _extract_heredoc(text: str, marker_line_prefix: str, terminator: str) -> str:
    start_idx = text.find(marker_line_prefix)
    _require(start_idx >= 0, f"missing heredoc starting with {marker_line_prefix!r}")
    newline_idx = text.find("\n", start_idx)
    _require(newline_idx >= 0, f"unterminated heredoc header {marker_line_prefix!r}")
    body_start = newline_idx + 1
    end_match = re.search(rf"^{re.escape(terminator)}$", text[body_start:], re.MULTILINE)
    _require(end_match is not None, f"unterminated heredoc {terminator!r}")
    assert end_match is not None
    return text[body_start : body_start + end_match.start()]


def _host_c_compiler() -> str:
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    _require(compiler is not None, "host_c_compiler_unavailable")
    assert compiler is not None
    return compiler


def check_services_package_hiding() -> dict[str, Any]:
    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    patcher = _load_script_module(ROOT / "runtime/patchers/patch-services-runtime.py", "xenoid_patch_services")
    patcher_source = (ROOT / "runtime/patchers/patch-services-runtime.py").read_text(encoding="utf-8")

    helper = str(getattr(patcher, "CONTROL_PACKAGE_HELPER_METHODS", ""))
    _require(
        ".method public static xenoidShouldFilterControlPackage("
        "Lcom/android/server/pm/pkg/PackageState;I)Z" in helper,
        "CONTROL_PACKAGE_HELPER_METHODS missing xenoidShouldFilterControlPackage signature",
    )
    _require('"dev.xenoid.daemon"' in helper, "control helper must match dev.xenoid.daemon")
    _require(
        "Landroid/os/UserHandle;->getAppId(I)I" in helper,
        "control helper must normalize caller UID via UserHandle.getAppId",
    )
    _require("0x2710" in helper, "control helper must guard app UID floor 10000 (0x2710)")
    _require(
        "Lcom/android/server/pm/pkg/PackageState;->getAppId()I" in helper,
        "control helper must allow daemon self-visibility",
    )
    _require("const/4 v0, 0x1" in helper, "control helper must return true (1) when filtering")

    for const_name in ("APPS_FILTER_CONTROL_PATCHED", "APPS_FILTER_PATCHED"):
        snippet = str(getattr(patcher, const_name, ""))
        call_pos = snippet.find(
            "Lcom/android/server/pm/ComputerEngine;->xenoidShouldFilterControlPackage("
            "Lcom/android/server/pm/pkg/PackageState;I)Z"
        )
        is_system_pos = snippet.find("Lcom/android/server/pm/pkg/PackageState;->isSystem()Z")
        _require(call_pos >= 0, f"{const_name} missing xenoidShouldFilterControlPackage call")
        _require(
            is_system_pos > call_pos,
            f"{const_name} must evaluate control-package filter before PackageState.isSystem()",
        )

    base_patched = str(getattr(patcher, "APPS_FILTER_BASE_PATCHED", ""))
    _require(
        "Lcom/android/server/pm/ComputerEngine;->xenoidShouldFilterControlPackage("
        "Lcom/android/server/pm/pkg/PackageState;I)Z" in base_patched,
        "APPS_FILTER_BASE_PATCHED missing xenoidShouldFilterControlPackage call",
    )
    _require(
        "return v3" in base_patched and "const/4 v3, 0x1" in base_patched,
        "APPS_FILTER_BASE_PATCHED must return true (1) when control package is filtered",
    )
    for required_wiring in (
        "APPS_FILTER_BASE_ANCHOR",
        "APPS_FILTER_BASE_PATCHED",
        "APPS_FILTER_ANCHOR",
        "APPS_FILTER_CONTROL_PATCHED",
        "APPS_FILTER_PATCHED",
        "CONTROL_PACKAGE_HELPER_METHODS",
    ):
        _require(
            patcher_source.count(required_wiring) >= 2,
            f"patch-services-runtime.py defines but does not wire {required_wiring}",
        )

    manifest_path = ROOT / "daemon/app/src/main/AndroidManifest.xml"
    manifest = ET.parse(manifest_path).getroot()
    permissions = {
        el.attrib.get(f"{ANDROID_NS}name", "")
        for el in manifest.findall("uses-permission")
    }
    _require(
        "android.permission.FOREGROUND_SERVICE_SPECIAL_USE" in permissions,
        "daemon manifest missing FOREGROUND_SERVICE_SPECIAL_USE permission",
    )
    _require(
        "android.permission.FOREGROUND_SERVICE_DATA_SYNC" not in permissions,
        "daemon manifest still declares FOREGROUND_SERVICE_DATA_SYNC",
    )
    app = manifest.find("application")
    _require(app is not None, "daemon manifest missing <application>")
    assert app is not None
    label = app.attrib.get(f"{ANDROID_NS}label", "")
    _require(
        bool(label) and "xenoid" not in label.casefold(),
        f"daemon application label leaks brand: {label!r}",
    )

    categories = [
        cat.attrib.get(f"{ANDROID_NS}name", "")
        for cat in app.findall(".//intent-filter/category")
    ]
    _require(
        "android.intent.category.LAUNCHER" not in categories,
        "daemon manifest must not advertise android.intent.category.LAUNCHER",
    )

    main_activity = next(
        (el for el in app.findall("activity") if el.attrib.get(f"{ANDROID_NS}name") == ".MainActivity"),
        None,
    )
    _require(main_activity is not None, "daemon manifest missing .MainActivity")
    assert main_activity is not None
    main_cats = {
        cat.attrib.get(f"{ANDROID_NS}name", "")
        for cat in main_activity.findall("./intent-filter/category")
    }
    _require(
        "android.intent.category.DEFAULT" in main_cats,
        ".MainActivity must retain android.intent.category.DEFAULT for explicit bootstrap",
    )

    daemon_service = next(
        (el for el in app.findall("service") if el.attrib.get(f"{ANDROID_NS}name") == ".XenoidDaemonService"),
        None,
    )
    _require(daemon_service is not None, "daemon manifest missing .XenoidDaemonService")
    assert daemon_service is not None
    _require(
        daemon_service.attrib.get(f"{ANDROID_NS}foregroundServiceType") == "specialUse",
        ".XenoidDaemonService must declare foregroundServiceType='specialUse'",
    )
    service_props = {
        prop.attrib.get(f"{ANDROID_NS}name", ""): prop.attrib.get(f"{ANDROID_NS}value", "")
        for prop in daemon_service.findall("property")
    }
    _require(
        bool(service_props.get("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE")),
        ".XenoidDaemonService missing PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
    )
    return {
        "daemonLabel": label,
        "launcherCategoryPresent": False,
        "specialUseFgs": True,
        "smaliPredicatesVerified": True,
    }


def check_init_ril_and_props_markers() -> dict[str, Any]:
    context_script = (ROOT / "scripts/make-runtime-context.sh").read_text(encoding="utf-8")
    init_rc = _extract_heredoc(context_script, 'cat > "$OUT/payload/init.gs101.rc" <<\'RC\'', "RC")
    dockerfile = _extract_heredoc(context_script, 'cat > "$OUT/Dockerfile" <<DOCKER', "DOCKER")

    declared_services: list[str] = []
    started_services: list[str] = []
    setprop_keys: list[str] = []
    for raw_line in init_rc.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] == "service" and len(parts) >= 2:
            declared_services.append(parts[1])
        elif parts[0] in {"start", "exec_start"} and len(parts) >= 2:
            started_services.append(parts[1])
        elif parts[0] == "setprop" and len(parts) >= 2:
            setprop_keys.append(parts[1])

    branded_services = [
        name for name in (*declared_services, *started_services)
        if "xenoid" in name.casefold() or "redroid" in name.casefold()
    ]
    _require(not branded_services, f"init.gs101.rc contains branded service names: {branded_services}")

    expected_services = {
        "vendor.inputflinger-hal",
        "vendor.ril-netctl",
        "vendor.gs101-sysfs",
        "vendor.gs101-props",
        "vendor.sensors-hal-aidl",
        "vendor.radio-config-aidl",
    }
    missing_services = sorted(expected_services - set(declared_services))
    _require(not missing_services, f"init.gs101.rc missing expected services: {missing_services}")

    branded_setprops = [
        key for key in setprop_keys
        if "xenoid" in key.casefold() or "redroid" in key.casefold()
    ]
    _require(
        not branded_setprops,
        f"init.gs101.rc sets branded property keys visible to apps: {branded_setprops}",
    )

    _require(
        "payload/init.gs101.rc /system/etc/init/init.gs101.rc" in dockerfile,
        "Dockerfile must install /system/etc/init/init.gs101.rc",
    )
    _require(
        "/system/etc/init/xenoid.rc" not in dockerfile,
        "Dockerfile must not install branded /system/etc/init/xenoid.rc",
    )
    _require(
        "/vendor/lib64/libril-gs101.so" in dockerfile,
        "Dockerfile must stage RIL to /vendor/lib64/libril-gs101.so",
    )
    _require(
        "/vendor/lib64/libxenoid-ril.so" not in dockerfile,
        "Dockerfile must not stage RIL as /vendor/lib64/libxenoid-ril.so",
    )
    for required_stage in (
        "/vendor/lib64/hw/audio.primary.raven.so",
        "/vendor/etc/audio_policy_configuration.xml",
        "/vendor/etc/media_codecs.xml",
        "/vendor/bin/hw/android.hardware.gnss-service.raven",
        "/vendor/bin/hw/android.hardware.biometrics.fingerprint-service.raven",
        "/system/etc/permissions/xenoid-hardware-features.xml",
        "payload/toybox /system/bin/toybox",
        "payload/toolbox /system/bin/toolbox",
    ):
        _require(required_stage in dockerfile, f"Dockerfile missing required runtime stage: {required_stage}")
    _require(
        'patch-servicemanager-needed.py" "$OUT/payload/toybox" --library libpiex_shim.so' in context_script
        and 'patch-servicemanager-needed.py" "$OUT/payload/toolbox" --library libpiex_shim.so' in context_script,
        "make-runtime-context.sh must patch toybox and toolbox with leading libpiex_shim.so",
    )

    props_mod = _load_script_module(ROOT / "runtime/patchers/patch-runtime-props.py", "xenoid_patch_props")
    build = props_mod.load_build(props_mod.DEFAULT_PROFILE)
    partitions = props_mod.generated_partition_lines(build)
    vendor_lines = partitions.get("vendor_build.prop", [])
    system_lines = partitions.get("system_build.prop", [])

    _require(
        "vendor.rild.libpath=/vendor/lib64/libril-gs101.so" in vendor_lines,
        "vendor_build.prop must point vendor.rild.libpath to /vendor/lib64/libril-gs101.so",
    )
    _require(
        "ro.opengles.version=196610" in vendor_lines,
        "vendor_build.prop missing ro.opengles.version=196610",
    )
    _require(
        "ro.build.selinux=1" in system_lines,
        "system_build.prop missing ro.build.selinux=1",
    )

    forbidden_prop_markers = ("xenoid", "redroid", "userdebug", "test-keys", "x86_64")
    leaked_prop_lines: list[str] = []
    for part_name, lines in partitions.items():
        for line in lines:
            lowered = line.casefold()
            if any(marker in lowered for marker in forbidden_prop_markers):
                leaked_prop_lines.append(f"{part_name}: {line}")
    _require(
        not leaked_prop_lines,
        f"generated build.prop lines contain forbidden markers: {leaked_prop_lines}",
    )

    patched_sample = props_mod.patch_file(
        "ro.keep=1\nro.boot.redroid_gpu_mode=guest\nro.build.tags=test-keys\nro.foo=userdebug\nro.arch=x86_64\n",
        ["ro.build.tags=release-keys"],
    )
    for forbidden in ("redroid", "test-keys", "userdebug", "x86_64"):
        _require(
            forbidden not in patched_sample.casefold(),
            f"patch_file failed to strip forbidden stock marker {forbidden!r}",
        )
    _require("ro.keep=1" in patched_sample, "patch_file dropped unrelated property")

    ril_result = _run_host_script("tests/contracts/test-ril-source.py")
    return {
        "initServices": sorted(declared_services),
        "rilLibPath": "/vendor/lib64/libril-gs101.so",
        "openglesVersion": "196610",
        "rilContract": ril_result,
    }


PROP_AREA_PROBE = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define main xenoid_prop_area_real_main
#include "xenoid_prop_area.c"
#undef main

static void expect_eq(const char *key, const char *expected) {
    const char *actual = desired_value(key);
    if (!actual || strcmp(actual, expected) != 0) {
        fprintf(stderr, "prop_area mismatch key=%s actual=%s expected=%s\n",
                key, actual ? actual : "(null)", expected);
        assert(0);
    }
}

int main(void) {
    xenoid_policy_defaults(&g_policy);
    g_patch_identity = 1;
    expect_eq("ro.kernel.qemu", "");
    expect_eq("ro.boot.qemu", "");
    expect_eq("ro.boot.use_memfd", "");
    expect_eq("ro.boot.use_redroid_c2", "");
    expect_eq("ro.boot.redroid_gpu_mode", "");
    expect_eq("ro.kernel.redroid.width", "");
    expect_eq("init.svc.redroid_net", "");
    expect_eq("ro.debuggable", "0");
    expect_eq("ro.secure", "1");
    expect_eq("ro.adb.secure", "1");
    expect_eq("ro.hardware", "raven");
    expect_eq("ro.board.platform", "gs101");
    expect_eq("ro.boot.verifiedbootstate", "green");
    expect_eq("ro.build.tags", "release-keys");
    expect_eq("ro.build.type", "user");
    expect_eq("ro.build.product", "raven");
    expect_eq("ro.build.flavor", "raven-user");
    assert(desired_value("ro.serialno") == NULL);
    assert(desired_value("ro.boot.serialno") == NULL);
    puts("prop_area_ok");
    return 0;
}
'''

ZYGOTE_PROP_PROBE = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uid_t g_test_uid = 10123;
static uid_t xenoid_test_getuid(void) { return g_test_uid; }

#define getuid xenoid_test_getuid
#define syscall xenoid_test_syscall
#define xenoid_zygote_init xenoid_zygote_init_disabled
#include "xenoid_zygote.c"
#undef xenoid_zygote_init
#undef syscall
#undef getuid

struct fake_prop {
    const char *name;
    const char *value;
};

static const struct fake_prop kBacking[] = {
    {"persist.xenoid.drm.id", "0123456789abcdef0123456789abcdef"},
    {"ro.boot.redroid_gpu_mode", "guest"},
    {"ro.redroid.width", "1440"},
    {"persist.redroid.gpu_mode", "guest"},
    {"vendor.redroid.audio", "1"},
    {"ro.kernel.redroid.fps", "60"},
    {"ro.boot.use_redroid_c2", "1"},
    {"ro.boot.use_memfd", "1"},
    {"ro.kernel.qemu", "1"},
    {"ro.boot.qemu", "1"},
    {"init.svc.redroid_net", "stopped"},
    {"ro.boottime.redroid_net", "1234"},
    {"init.svc.xenoid-input", "running"},
    {"ro.boottime.xenoid-input", "2345"},
    {"vendor.rild.libpath", "/vendor/lib64/libril-gs101.so"},
    {"ro.hardware.egl", "swiftshader"},
    {"ro.hardware.vulkan", "pastel"},
    {"ro.hardware.gralloc", "redroid"},
    {"ro.hardware.graphics", "redroid"},
    {"ro.hardware.audio", "redroid"},
    {"ro.hardware.hwcomposer", "redroid"},
    {"ro.hardware.audio.primary", "redroid"},
    {"ro.hardware.camera", "redroid"},
    {"ro.hardware.sensors", "redroid"},
    {"ro.hardware.gnss", "redroid"},
    {"ro.hardware.biometrics.fingerprint", "redroid"},
    {"ro.hardware", "redroid"},
    {"ro.board.platform", "redroid"},
    {"ro.product.model", "Pixel 6 Pro"},
};

static const void *fake_find(const char *name) {
    for (size_t i = 0; i < sizeof(kBacking) / sizeof(kBacking[0]); i++) {
        if (strcmp(kBacking[i].name, name) == 0) return &kBacking[i];
    }
    return NULL;
}

static int fake_get(const char *name, char *value) {
    const struct fake_prop *p = (const struct fake_prop *)fake_find(name);
    if (!p) { if (value) value[0] = 0; return 0; }
    size_t n = strlen(p->value);
    if (value) memcpy(value, p->value, n + 1);
    return (int)n;
}

static void fake_rcb(const void *pi, rcb_cb_t cb, void *cookie) {
    const struct fake_prop *p = (const struct fake_prop *)pi;
    if (p && cb) cb(cookie, p->name, p->value, 1u);
}

static int fake_read(const void *pi, char *name, char *value) {
    const struct fake_prop *p = (const struct fake_prop *)pi;
    if (!p) return 0;
    if (name) copy_bounded(name, p->name, XENOID_PROP_NAME_MAX);
    return (int)copy_bounded(value, p->value, XENOID_PROP_VALUE_MAX);
}

static uint32_t fake_serial(const void *pi) {
    const struct fake_prop *p = (const struct fake_prop *)pi;
    if (!p) return 0u;
    return XENOID_PROP_SERIAL(strlen(p->value), 0u);
}

static int fake_foreach(foreach_cb_t propfn, void *cookie) {
    for (size_t i = 0; i < sizeof(kBacking) / sizeof(kBacking[0]); i++) {
        propfn(&kBacking[i], cookie);
    }
    return 0;
}

struct seen_state {
    int total;
    int leaked_hidden;
    int leaked_value;
    int saw_model;
    char egl_seen[64];
    char vulkan_seen[64];
};

static void record_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    (void)serial;
    struct seen_state *s = (struct seen_state *)cookie;
    s->total++;
    if (strcmp(name, "ro.product.model") == 0 && strcmp(value, "Pixel 6 Pro") == 0) s->saw_model = 1;
    if (strcmp(name, "ro.hardware.egl") == 0) snprintf(s->egl_seen, sizeof(s->egl_seen), "%s", value);
    if (strcmp(name, "ro.hardware.vulkan") == 0) snprintf(s->vulkan_seen, sizeof(s->vulkan_seen), "%s", value);
    if (strstr(name, "xenoid") || strstr(name, "redroid") || strstr(name, "qemu")
            || strcmp(name, "ro.boot.use_memfd") == 0
            || strcmp(name, "vendor.rild.libpath") == 0) {
        s->leaked_hidden++;
    }
    if (strstr(value, "redroid") || strstr(value, "xenoid")) {
        s->leaked_value++;
    }
}

static void visit_prop(const void *pi, void *cookie) {
    __system_property_read_callback(pi, record_cb, cookie);
}

int main(void) {
    real_get = fake_get;
    real_find = fake_find;
    real_read = fake_read;
    real_rcb = fake_rcb;
    real_foreach = fake_foreach;
    real_serial = fake_serial;

    static const char *const kHidden[] = {
        "persist.xenoid.drm.id",
        "ro.boot.redroid_gpu_mode",
        "ro.redroid.width",
        "persist.redroid.gpu_mode",
        "vendor.redroid.audio",
        "ro.kernel.redroid.fps",
        "ro.boot.use_redroid_c2",
        "ro.boot.use_memfd",
        "ro.kernel.qemu",
        "ro.boot.qemu",
        "init.svc.redroid_net",
        "ro.boottime.redroid_net",
        "init.svc.xenoid-input",
        "ro.boottime.xenoid-input",
        "vendor.rild.libpath",
    };

    static const char *const kHalRaven[] = {
        "ro.hardware.gralloc",
        "ro.hardware.graphics",
        "ro.hardware.audio",
        "ro.hardware.hwcomposer",
        "ro.hardware.audio.primary",
        "ro.hardware.camera",
        "ro.hardware.sensors",
        "ro.hardware.gnss",
        "ro.hardware.biometrics.fingerprint",
    };

    const uid_t privileged[] = {0, 1000, 2000, 9999};
    for (size_t u = 0; u < sizeof(privileged) / sizeof(privileged[0]); u++) {
        g_test_uid = privileged[u];
        for (size_t i = 0; i < sizeof(kHidden) / sizeof(kHidden[0]); i++) {
            assert(xenoid_property_hidden(kHidden[i]) == 0);
            assert(__system_property_find(kHidden[i]) != NULL);
        }
        char buf[128] = {0};
        assert(__system_property_get("ro.hardware.egl", buf) > 0 && strcmp(buf, "swiftshader") == 0);
        assert(__system_property_get("ro.hardware.vulkan", buf) > 0 && strcmp(buf, "pastel") == 0);
        for (size_t i = 0; i < sizeof(kHalRaven) / sizeof(kHalRaven[0]); i++) {
            assert(__system_property_get(kHalRaven[i], buf) > 0 && strcmp(buf, "redroid") == 0);
        }
    }

    const uid_t apps[] = {10000, 10123, 99001};
    for (size_t u = 0; u < sizeof(apps) / sizeof(apps[0]); u++) {
        g_test_uid = apps[u];
        for (size_t i = 0; i < sizeof(kHidden) / sizeof(kHidden[0]); i++) {
            assert(xenoid_property_hidden(kHidden[i]) == 1);
            assert(__system_property_find(kHidden[i]) == NULL);
            char buf[128] = "sentinel";
            assert(__system_property_get(kHidden[i], buf) == 0 && buf[0] == 0);
        }
        assert(xenoid_property_hidden("ro.product.model") == 0);
        char buf[128] = {0};
        assert(__system_property_get("ro.hardware.egl", buf) > 0 && strcmp(buf, "swiftshader") == 0);
        assert(__system_property_get("ro.hardware.vulkan", buf) > 0 && strcmp(buf, "pastel") == 0);
        for (size_t i = 0; i < sizeof(kHalRaven) / sizeof(kHalRaven[0]); i++) {
            assert(__system_property_get(kHalRaven[i], buf) > 0 && strcmp(buf, "raven") == 0);
        }
        assert(__system_property_get("ro.hardware", buf) > 0 && strcmp(buf, "raven") == 0);
        assert(__system_property_get("ro.board.platform", buf) > 0 && strcmp(buf, "gs101") == 0);
        assert(__system_property_get("ro.crypto.state", buf) > 0 && strcmp(buf, "encrypted") == 0);
        assert(__system_property_get("ro.crypto.type", buf) > 0 && strcmp(buf, "file") == 0);

        /* Synthetic prop_info tokens must satisfy Android 13 Bionic ABI:
           4-byte aligned, real serial/value/name layout, and readable via
           __system_property_read(pi, NULL, value) and __system_property_serial. */
        static const struct { const char *name; const char *value; } kSynth[] = {
            {"ro.crypto.state", "encrypted"},
            {"ro.crypto.type", "file"},
            {"service.adb.tls.port", "-1"},
            {"persist.adb.tls_server.enable", ""},
        };
        for (size_t i = 0; i < sizeof(kSynth) / sizeof(kSynth[0]); i++) {
            const void *pi = __system_property_find(kSynth[i].name);
            assert(pi != NULL);
            assert((((uintptr_t)pi) & 3u) == 0u);
            const struct xenoid_prop_record *raw = (const struct xenoid_prop_record *)pi;
            assert((raw->serial & 1u) == 0u);
            assert((raw->serial & (1u << 16)) == 0u);
            assert((raw->serial >> 24) == strlen(kSynth[i].value));
            assert(strcmp(raw->value, kSynth[i].value) == 0);
            assert(strcmp(raw->name, kSynth[i].name) == 0);
            assert(__system_property_serial(pi) == raw->serial);

            char val_only[92] = "dirty";
            assert(__system_property_read(pi, NULL, val_only) == (int)strlen(kSynth[i].value));
            assert(strcmp(val_only, kSynth[i].value) == 0);

            char name32[32];
            char val92[92];
            memset(name32, 'Z', sizeof(name32));
            memset(val92, 'Z', sizeof(val92));
            assert(__system_property_read(pi, name32, val92) == (int)strlen(kSynth[i].value));
            assert(strcmp(name32, kSynth[i].name) == 0);
            assert(strcmp(val92, kSynth[i].value) == 0);
        }

        /* Long spoofed property name (>31 chars) must truncate name to PROP_NAME_MAX-1
           without overflowing a caller's char name[32] buffer, and return spoofed value. */
        const void *fp_pi = __system_property_find("ro.hardware.biometrics.fingerprint");
        assert(fp_pi != NULL);
        struct { char name[32]; uint64_t guard; } name_frame;
        memset(name_frame.name, 'A', sizeof(name_frame.name));
        name_frame.guard = 0xdeadbeefcafebabeULL;
        char fp_val[92] = {0};
        assert(__system_property_read(fp_pi, name_frame.name, fp_val) == 5);
        assert(strcmp(fp_val, "raven") == 0);
        assert(name_frame.guard == 0xdeadbeefcafebabeULL);
        assert(strlen(name_frame.name) == 31);
        assert((__system_property_serial(fp_pi) >> 24) == 5u);

        /* Hidden backing prop_info passed directly to __system_property_read / _serial
           must remain masked for app UIDs, and __system_property_find_nth must skip hidden entries. */
        const void *hidden_pi = fake_find("persist.xenoid.drm.id");
        assert(hidden_pi != NULL);
        char hid_val[92] = "leak";
        assert(__system_property_read(hidden_pi, NULL, hid_val) == 0 && hid_val[0] == '\0');
        assert(__system_property_serial(hidden_pi) == 0u);
        unsigned nth_count = 0;
        for (unsigned idx = 0; ; idx++) {
            const void *p = __system_property_find_nth(idx);
            if (!p) break;
            char nbuf[32] = {0}, vbuf[92] = {0};
            __system_property_read(p, nbuf, vbuf);
            assert(strstr(nbuf, "xenoid") == NULL && strstr(nbuf, "redroid") == NULL);
            nth_count++;
        }
        assert(nth_count == 14);

        struct seen_state state;
        memset(&state, 0, sizeof(state));
        assert(__system_property_foreach(visit_prop, &state) == 0);
        assert(state.leaked_hidden == 0);
        assert(state.leaked_value == 0);
        assert(state.saw_model == 1);
        assert(strcmp(state.egl_seen, "swiftshader") == 0);
        assert(strcmp(state.vulkan_seen, "pastel") == 0);
        assert(state.total == 14);
    }
    puts("zygote_props_ok");
    return 0;
}
'''

MACOS_VFS_STUB = r'''
#ifndef XENOID_TEST_SYS_VFS_H
#define XENOID_TEST_SYS_VFS_H
#include <stdint.h>
typedef struct { int __val[2]; } fsid_t_compat;
struct statfs {
    long f_type;
    long f_bsize;
    unsigned long long f_blocks;
    unsigned long long f_bfree;
    unsigned long long f_bavail;
    unsigned long long f_files;
    unsigned long long f_ffree;
    fsid_t_compat f_fsid;
    long f_namelen;
    long f_flags;
};
#ifndef __NR_statfs
#define __NR_statfs 43
#endif
#ifndef __NR_fstatfs
#define __NR_fstatfs 44
#endif
#endif
'''


def check_property_hiding_host_probe() -> dict[str, Any]:
    compiler = _host_c_compiler()
    with tempfile.TemporaryDirectory(prefix="xenoid-stealth-props-") as directory:
        work = Path(directory)
        prop_area_src = work / "prop_area_probe.c"
        prop_area_bin = work / "prop_area_probe"
        prop_area_src.write_text(PROP_AREA_PROBE, encoding="ascii")
        build_pa = _run_subprocess([
            compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra",
            "-I", str(ROOT / "native/xenoid-hide"),
            str(prop_area_src),
            str(ROOT / "native/xenoid-hide/xenoid_policy.c"),
            "-o", str(prop_area_bin),
        ], timeout=15)
        _require(build_pa.returncode == 0, f"prop_area probe compile failed: {build_pa.stderr}")
        run_pa = _run_subprocess([str(prop_area_bin)], timeout=5)
        _require(
            run_pa.returncode == 0 and run_pa.stdout.strip() == "prop_area_ok",
            f"prop_area probe failed: {run_pa.stderr or run_pa.stdout}",
        )

        zygote_src = work / "zygote_prop_probe.c"
        zygote_bin = work / "zygote_prop_probe"
        zygote_src.write_text(ZYGOTE_PROP_PROBE, encoding="ascii")
        extra_includes: list[str] = []
        if sys.platform != "linux":
            stub_dir = work / "stubs"
            (stub_dir / "sys").mkdir(parents=True, exist_ok=True)
            (stub_dir / "sys/vfs.h").write_text(MACOS_VFS_STUB, encoding="ascii")
            extra_includes = ["-I", str(stub_dir)]
        link_flags = ["-pthread"] + ([] if sys.platform == "darwin" else ["-ldl"])
        build_zg = _run_subprocess([
            compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra",
            "-DXENOID_COMBINED_SHIM",
            *extra_includes,
            "-I", str(ROOT / "native/xenoid-zygote"),
            "-I", str(ROOT / "native/xenoid-hide"),
            str(zygote_src),
            str(ROOT / "native/xenoid-hide/xenoid_policy.c"),
            *link_flags,
            "-o", str(zygote_bin),
        ], timeout=15)
        _require(build_zg.returncode == 0, f"zygote property probe compile failed: {build_zg.stderr}")
        run_zg = _run_subprocess([str(zygote_bin)], timeout=5)
        _require(
            run_zg.returncode == 0 and run_zg.stdout.strip() == "zygote_props_ok",
            f"zygote property probe failed: {run_zg.stderr or run_zg.stdout}",
        )
    zygote_src_text = (ROOT / "native/xenoid-zygote/xenoid_zygote.c").read_text(encoding="utf-8")
    _require(
        '/proc/self/exe' in zygote_src_text
        and '"app_process"' in zygote_src_text
        and '"zygote"' in zygote_src_text,
        "xenoid_zygote.c constructor must restrict mount setup to app_process/zygote executables",
    )
    return {
        "propAreaDesiredValues": True,
        "zygoteAppAndIsolatedPropertyHiding": True,
        "nonZygoteMountGuard": True,
    }


def check_path_and_mount_hiding() -> dict[str, Any]:
    hide_policy_res = _run_host_script("tests/contracts/test-hide-policy.py")
    native_shim_res = _run_host_script("tests/smoke/smoke-native-shim.py")

    pivot_src = (ROOT / "native/xenoid-pivot/xenoid_pivot.c").read_text(encoding="utf-8")
    overlay_src = (ROOT / "native/xenoid-hide/xenoid_overlay.c").read_text(encoding="utf-8")
    rootfs_src = (ROOT / "scripts/make-rootfs-image.sh").read_text(encoding="utf-8")
    ebpf_src = (ROOT / "native/xenoid-ebpf/xenoid_pathhide.bpf.c").read_text(encoding="utf-8")
    kmod_src = (ROOT / "native/xenoid-kmod/xenoid_kmod.c").read_text(encoding="utf-8")
    dirent_src = (ROOT / "native/xenoid-kmod/xenoid_dirent.h").read_text(encoding="utf-8")
    shim_src = (ROOT / "native/xenoid-shim/xenoid_shim.c").read_text(encoding="utf-8")

    _require(
        'mount("tmpfs", "/mnt/vendor/persist_staging", "tmpfs", 0, "mode=0700,uid=0,gid=0")' in pivot_src,
        "xenoid_pivot.c must mount tmpfs at /mnt/vendor/persist_staging with mode=0700,uid=0,gid=0",
    )
    _require('"/xenoid"' not in pivot_src, "xenoid_pivot.c still references legacy /xenoid mountpoint")
    _require(".scope_registered" in pivot_src, "xenoid_pivot.c missing pre-init runtime scope barrier")
    _require(
        '"/mnt/vendor/persist_staging"' in overlay_src and '"/xenoid/overlay.d"' not in overlay_src,
        "xenoid_overlay.c must stage overlays under /mnt/vendor/persist_staging",
    )
    _require(
        "mnt/vendor/persist_staging" in rootfs_src,
        "make-rootfs-image.sh must create mnt/vendor/persist_staging",
    )
    for token in (
        '"/xenoid"',
        '"persist_staging"',
        '"xenoid-"',
        '".fs64"',
        '"redroid"',
        '"/dev/socket/.inputd"',
        '"/dev/socket/.xenoid_audio_tap"',
        '"/sys/fs/selinux/"',
        'SEC("lsm/file_open")',
        'SEC("lsm/inode_getattr")',
        'SEC("lsm/inode_permission")',
        'SEC("lsm/inode_readlink")',
        'SEC("lsm/socket_create")',
        'SEC("lsm/ptrace_access_check")',
        'SEC("lsm/path_unlink")',
        'SEC("lsm/path_rmdir")',
        'SEC("lsm/path_rename")',
        "runtime_scopes",
        "runtime_cgroups",
    ):
        _require(token in ebpf_src, f"xenoid_pathhide.bpf.c missing BPF LSM hook/marker {token}")
    for token in (
        '"iterate_dir"',
        '"show_mountinfo"',
        '"show_vfsmnt"',
        '"show_vfsstat"',
        '"diskstats_show"',
        '"vfs_statfs"',
        "runtime_scope",
        "POWER_SUPPLY_PROP_TECHNOLOGY",
    ):
        _require(token in kmod_src, f"xenoid_kmod.c missing kernel protection hook/marker {token}")
    for removed in ("do_sys_openat2", "stash_put", "__arm64_sys_statx", "__arm64_sys_newfstatat"):
        _require(removed not in kmod_src, f"xenoid_kmod.c still retains removed post-open/stash hook {removed}")
    for removed in ("getauxval", "sched_getaffinity", "dl_iterate_phdr", "pthread_getname_np", "is_auxv_file", "is_environ_file", "is_limits_file"):
        _require(removed not in shim_src, f"xenoid_shim.c still retains diverging userspace hook {removed}")
    _require("name[0] == 's' && name[1] == 'u'" in dirent_src or '"su"' in dirent_src, "xenoid_dirent.h missing dirent marker \"su\"")
    _require("p[1] == 'e' && p[2] == 'n'" in dirent_src or '"xenoid"' in dirent_src, "xenoid_dirent.h missing dirent marker \"xenoid\"/\"xen\"")
    for token in ('"magisk"', '"zygisk"', '"frida"', '"redroid"', '".fs64"', '".inputd"', '"persist_staging"'):
        _require(token in dirent_src, f"xenoid_dirent.h missing dirent marker {token}")

    return {
        "hidePolicyContract": hide_policy_res,
        "nativeShimContract": native_shim_res,
        "stagingMountpoint": "/mnt/vendor/persist_staging",
        "ebpfAndKmodHooksVerified": True,
    }


def check_graphics_identity_contract() -> dict[str, Any]:
    return _run_host_script("tests/contracts/test-graphics-identity.py")


def check_dynamic_telemetry_contracts() -> dict[str, Any]:
    mem_res = _run_host_script("tests/smoke/smoke-memory-proc-overlay.py")
    power_res = _run_host_script("tests/smoke/smoke-power-supply-overlay.py")
    hook_res = _run_host_script("tests/smoke/smoke-hook-surfaces.py")

    telemetry_hdr = (ROOT / "native/xenoid-kmod/xenoid_telemetry.h").read_text(encoding="utf-8")
    overlay_src = (ROOT / "native/xenoid-hide/xenoid_overlay.c").read_text(encoding="utf-8")
    shim_src = (ROOT / "native/xenoid-shim/xenoid_shim.c").read_text(encoding="utf-8")

    for forbidden in ("msm_serial", "kgsl-3d0"):
        _require(forbidden not in shim_src, f"xenoid_shim.c retains Qualcomm marker {forbidden!r}")
    _require(
        'strncmp(tty, "ttyMSM", 6)' in overlay_src,
        "xenoid_overlay.c must gate Qualcomm serial/iomem markers behind ttyMSM/qcom",
    )
    _require(
        "XENOID_SOC_QCOM_SM" in telemetry_hdr,
        "xenoid_telemetry.h must gate Qualcomm telemetry markers behind XENOID_SOC_QCOM_SM",
    )

    for required in (
        "XENOID_RAVEN_CPUS 8",
        "exynos4210-uart",
        "14700000.ufs",
        "1c500000.mali",
        "arch_timer",
        "sec_ts",
        "IPI0",
        "IPI5",
    ):
        _require(required in telemetry_hdr, f"xenoid_telemetry.h missing Tensor gs101 telemetry symbol {required!r}")

    return {
        "memoryAndInterruptsProbe": mem_res,
        "powerSupplyProbe": power_res,
        "touchImuProbe": hook_res,
        "tensorGs101Clean": True,
    }


def check_virtual_hal_contracts() -> dict[str, Any]:
    audio_res = _run_host_script("tests/contracts/test-audio-hal.py")
    gnss_res = _run_host_script("tests/contracts/test-gnss-location.py")
    fp_res = _run_host_script("tests/contracts/test-fingerprint-hal.py")
    cam_res = _run_host_script("tests/contracts/test-camera-controls.py")

    cam_meta = (ROOT / "native/xenoid-camerahal/camera_metadata.cpp").read_text(encoding="utf-8")
    _require(
        re.search(
            r"ANDROID_INFO_SUPPORTED_HARDWARE_LEVEL\s*,\s*0\b",
            cam_meta,
        ) is not None,
        "camera_metadata.cpp must advertise ANDROID_INFO_SUPPORTED_HARDWARE_LEVEL = 0 (LIMITED)",
    )
    _require(
        re.search(r"ANDROID_SENSOR_INFO_TIMESTAMP_SOURCE\s*,\s*1\b", cam_meta) is not None,
        "camera_metadata.cpp must advertise ANDROID_SENSOR_INFO_TIMESTAMP_SOURCE = 1 (REALTIME)",
    )
    _require(
        re.search(r"ANDROID_CONTROL_AE_LOCK_AVAILABLE\s*,\s*1\b", cam_meta) is not None
        and re.search(r"ANDROID_CONTROL_AWB_LOCK_AVAILABLE\s*,\s*1\b", cam_meta) is not None,
        "camera_metadata.cpp must advertise AE/AWB lock availability",
    )
    _require(
        re.search(r"afModes\s*=\s*\{\s*0\s*,\s*1\s*,\s*2\s*,\s*3\s*,\s*4\s*\}", cam_meta) is not None,
        "camera_metadata.cpp must advertise rear AF modes {0, 1, 2, 3, 4}",
    )

    fp_src = (ROOT / "native/xenoid-biometricshal/fingerprint_service.cpp").read_text(encoding="utf-8")
    _require(
        "SensorStrength::STRONG" in fp_src,
        "fingerprint_service.cpp must declare SensorStrength::STRONG",
    )
    _require(
        "FingerprintSensorType::UNDER_DISPLAY_OPTICAL" in fp_src,
        "fingerprint_service.cpp must declare UNDER_DISPLAY_OPTICAL sensor type",
    )
    _require(
        re.search(r"720\s*,\s*2436\s*,\s*105", fp_src) is not None,
        "fingerprint_service.cpp must expose Raven UDFPS location (720, 2436, 105)",
    )

    return {
        "audioHal": audio_res,
        "gnssHal": gnss_res,
        "fingerprintHal": fp_res,
        "cameraControls": cam_res,
        "cameraHardwareLevel": "LIMITED",
        "fingerprintStrength": "STRONG",
    }


def check_hardware_features_xml() -> dict[str, Any]:
    xml_path = ROOT / "runtime/redroid/xenoid-hardware-features.xml"
    _require(xml_path.is_file(), "missing runtime/redroid/xenoid-hardware-features.xml")
    root = ET.parse(xml_path).getroot()
    _require(root.tag == "permissions" and not root.attrib, "xenoid-hardware-features.xml root must be <permissions>")

    available: set[str] = set()
    unavailable: set[str] = set()
    for child in root:
        _require(
            child.tag in {"feature", "unavailable-feature"} and set(child.attrib) == {"name"},
            f"unexpected element in xenoid-hardware-features.xml: {child.tag} {child.attrib}",
        )
        name = child.attrib["name"]
        target = available if child.tag == "feature" else unavailable
        _require(bool(name) and name not in target, f"duplicate or empty feature entry: {name!r}")
        target.add(name)

    overlap = sorted(available & unavailable)
    _require(not overlap, f"features declared both available and unavailable: {overlap}")

    missing_required = sorted(REQUIRED_HARDWARE_FEATURES - available)
    _require(
        not missing_required,
        f"xenoid-hardware-features.xml missing required Raven features: {missing_required}",
    )

    wrongly_unavailable = sorted(MUST_NOT_BE_UNAVAILABLE & unavailable)
    _require(
        not wrongly_unavailable,
        f"xenoid-hardware-features.xml still marks implemented features unavailable: {wrongly_unavailable}",
    )

    missing_unavailable = sorted(REQUIRED_UNAVAILABLE_FEATURES - unavailable)
    _require(
        not missing_unavailable,
        f"xenoid-hardware-features.xml must keep unimplemented features unavailable: {missing_unavailable}",
    )

    smoke_res = _run_host_script("tests/smoke/smoke-hardware-features.py", "--contract", str(xml_path))
    return {
        "availableCount": len(available),
        "unavailableCount": len(unavailable),
        "smokeContract": smoke_res,
    }


CHECKS: tuple[tuple[str, Callable[[], dict[str, Any]]], ...] = (
    ("services_package_hiding", check_services_package_hiding),
    ("init_ril_and_props_markers", check_init_ril_and_props_markers),
    ("property_hiding_host_probe", check_property_hiding_host_probe),
    ("path_and_mount_hiding", check_path_and_mount_hiding),
    ("graphics_identity_contract", check_graphics_identity_contract),
    ("dynamic_telemetry_contracts", check_dynamic_telemetry_contracts),
    ("virtual_hal_contracts", check_virtual_hal_contracts),
    ("hardware_features_xml", check_hardware_features_xml),
)


def _execute_check(name: str, fn: Callable[[], dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    started = time.monotonic()
    try:
        detail = fn()
    except Exception as exc:
        elapsed = round(time.monotonic() - started, 3)
        return name, {
            "ok": False,
            "durationSeconds": elapsed,
            "error": str(exc) or exc.__class__.__name__,
        }
    elapsed = round(time.monotonic() - started, 3)
    return name, {
        "ok": True,
        "durationSeconds": elapsed,
        "detail": detail,
    }


def main() -> int:
    started = time.monotonic()
    results_map: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_execute_check, name, fn) for name, fn in CHECKS]
        for future in futures:
            name, outcome = future.result()
            results_map[name] = outcome

    ordered_checks = {name: results_map[name] for name, _ in CHECKS}
    failed = [name for name, outcome in ordered_checks.items() if not outcome.get("ok")]
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "ok": not failed,
        "durationSeconds": round(time.monotonic() - started, 3),
        "failedChecks": failed,
        "checks": ordered_checks,
    }
    print(json.dumps(report, indent=2, sort_keys=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
