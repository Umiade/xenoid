#!/usr/bin/env bash
# Live stealth coherence runtime gate (Step 14).
# Builds and installs the ordinary + isolated-UID stealth probe APK onto an
# already-converged Xenoid instance, exercises raw syscalls / EGL+GLES3.2 /
# Vulkan / dynamic telemetry + tap IMU / audio / GNSS / fingerprint / Camera2 /
# Accessibility / package-hiding assertions, and uninstalls the probe in EXIT.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SCHEMA="dev.xenoid.stealth-runtime/v1"
PACKAGE="org.example.stealthruntimeprobe"
REMOTE_DIR="/sdcard/Android/data/$PACKAGE/files"
INSTANCE="${XENOID_INSTANCE:-default}"
OUT_PATH=""

emit_error() {
  local code="$1"
  local detail="${2:-}"
  local payload
  payload="$(python3 - "$SCHEMA" "$code" "$INSTANCE" "$detail" <<'PY'
import json
import sys
print(json.dumps({
    "ok": False,
    "schema": sys.argv[1],
    "error": sys.argv[2],
    "instance": sys.argv[3],
    "detail": sys.argv[4],
}, separators=(",", ":")))
PY
)"
  if [[ -n "$OUT_PATH" ]]; then
    mkdir -p "$(dirname "$OUT_PATH")"
    printf '%s\n' "$payload" > "$OUT_PATH"
  fi
  printf '%s\n' "$payload"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --instance)
      [[ $# -ge 2 ]] || { emit_error "invalid_arguments" "--instance requires a value"; exit 2; }
      INSTANCE="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || { emit_error "invalid_arguments" "--out requires a path"; exit 2; }
      OUT_PATH="$2"
      shift 2
      ;;
    *)
      emit_error "invalid_arguments" "unknown argument: $1"
      exit 2
      ;;
  esac
done

XENOID_BIN="$ROOT/xenoid"
[[ -x "$XENOID_BIN" ]] || XENOID_BIN="$ROOT/bin/xenoid"
[[ -x "$XENOID_BIN" ]] || { emit_error "xenoid_cli_unavailable" "cannot find ./xenoid"; exit 1; }

ADB_BIN="$(python3 - <<'PY'
import sys
sys.path.insert(0, "src")
from xenoid.util import which
print(which("adb") or "")
PY
)"
if [[ -z "$ADB_BIN" || ! -x "$ADB_BIN" ]]; then
  emit_error "runtime_unavailable" "adb binary is not available on host"
  exit 1
fi

ADB_TARGET="$(XENOID_INSTANCE="$INSTANCE" python3 - <<'PY' 2>/dev/null || true
import os
import pathlib
import sys
sys.path.insert(0, "src")
from xenoid.backend import RuntimeManager
from xenoid.config import resolve_instance
context, config, lease = resolve_instance(
    os.environ["XENOID_INSTANCE"], project_root=pathlib.Path.cwd(), env={}
)
print(RuntimeManager(context, config, lease).adb_target)
PY
)"
if [[ -z "$ADB_TARGET" ]]; then
  emit_error "runtime_unavailable" "instance '$INSTANCE' is not initialized or cannot resolve ADB target"
  exit 1
fi

# Verify a live converged device is reachable WITHOUT starting or rebooting it.
"$ADB_BIN" connect "$ADB_TARGET" >/dev/null 2>&1 || true
ADB_STATE="$("$ADB_BIN" -s "$ADB_TARGET" get-state 2>/dev/null | tr -d '\r\n' || true)"
if [[ "$ADB_STATE" != "device" ]]; then
  emit_error "runtime_unavailable" "no live adb device at $ADB_TARGET (state=${ADB_STATE:-offline})"
  exit 1
fi
BOOT_COMPLETED="$("$ADB_BIN" -s "$ADB_TARGET" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || true)"
if [[ "$BOOT_COMPLETED" != "1" ]]; then
  emit_error "runtime_unavailable" "target $ADB_TARGET is not booted (sys.boot_completed=${BOOT_COMPLETED:-empty})"
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-stealth-runtime.XXXXXX")"
INSTALLED=0

cleanup() {
  if [[ "$INSTALLED" == 1 ]]; then
    "$ADB_BIN" -s "$ADB_TARGET" shell am force-stop "$PACKAGE" >/dev/null 2>&1 || true
    "$ADB_BIN" -s "$ADB_TARGET" uninstall "$PACKAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# Build deterministic signed APK using existing SDK/NDK pattern.
if ! APK="$("$ROOT/tests/stealth-runtime-probe/build.sh" 2>"$TMP/build.err")"; then
  emit_error "probe_build_failed" "$(tail -n 20 "$TMP/build.err")"
  exit 1
fi
if [[ ! -s "$APK" ]]; then
  emit_error "probe_build_failed" "probe APK output missing"
  exit 1
fi

# Exercise stealth UI hierarchy dump before launching probe so the probe verifies
# AccessibilityManager remains disabled and empty afterward.
UI_DUMP_JSON="$TMP/ui-dump.json"
UI_DUMP_OK=0
if "$XENOID_BIN" --instance "$INSTANCE" ui dump >"$UI_DUMP_JSON" 2>"$TMP/ui-dump.err"; then
  UI_DUMP_OK=1
fi

# Clean any leftover probe APK, install fresh, and grant runtime permissions.
"$ADB_BIN" -s "$ADB_TARGET" uninstall "$PACKAGE" >/dev/null 2>&1 || true
if ! "$ADB_BIN" -s "$ADB_TARGET" install "$APK" >"$TMP/install.out" 2>&1; then
  emit_error "probe_install_failed" "$(cat "$TMP/install.out")"
  exit 1
fi
INSTALLED=1

for permission in \
  android.permission.RECORD_AUDIO \
  android.permission.ACCESS_COARSE_LOCATION \
  android.permission.ACCESS_FINE_LOCATION \
  android.permission.CAMERA; do
  if ! "$ADB_BIN" -s "$ADB_TARGET" shell pm grant "$PACKAGE" "$permission" >"$TMP/grant.out" 2>&1; then
    emit_error "probe_permission_failed" "failed to grant $permission: $(cat "$TMP/grant.out")"
    exit 1
  fi
done

"$ADB_BIN" -s "$ADB_TARGET" shell "rm -rf '$REMOTE_DIR'" >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell input keyevent KEYCODE_MENU >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell wm dismiss-keyguard >/dev/null 2>&1 || true
LOGCAT_SINCE="$("$ADB_BIN" -s "$ADB_TARGET" shell date '+%m-%d %H:%M:%S.000' 2>/dev/null | tr -d '\r' || true)"

if ! "$ADB_BIN" -s "$ADB_TARGET" shell am start -S -W -n "$PACKAGE/.ProbeActivity" >"$TMP/start.out" 2>&1; then
  emit_error "probe_launch_failed" "$(cat "$TMP/start.out")"
  exit 1
fi

# Wait for ProbeActivity to finish static/HAL checks + baseline IMU + Sample 1.
READY_SEEN=0
for _ in $(seq 1 300); do
  if "$ADB_BIN" -s "$ADB_TARGET" shell "test -f '$REMOTE_DIR/ready-for-tap.txt'" >/dev/null 2>&1; then
    READY_SEEN=1
    break
  fi
  if "$ADB_BIN" -s "$ADB_TARGET" shell "test -f '$REMOTE_DIR/probe-result.json'" >/dev/null 2>&1; then
    break
  fi
  sleep 0.15
done

TAP_JSON="$TMP/tap.json"
TAP_OK=0
if [[ "$READY_SEEN" == 1 ]]; then
  if "$XENOID_BIN" --instance "$INSTANCE" input tap 720 1560 >"$TAP_JSON" 2>"$TMP/tap.err"; then
    TAP_OK=1
  fi
  "$ADB_BIN" -s "$ADB_TARGET" shell "printf 'dispatched=1\n' > '$REMOTE_DIR/tap-dispatched.txt'" >/dev/null 2>&1 || true
fi

# Wait for final atomic probe-result.json.
PROBE_JSON="$TMP/probe-result.json"
RESULT_READY=0
for _ in $(seq 1 120); do
  if "$ADB_BIN" -s "$ADB_TARGET" shell "test -f '$REMOTE_DIR/probe-result.json'" >/dev/null 2>&1; then
    "$ADB_BIN" -s "$ADB_TARGET" exec-out cat "$REMOTE_DIR/probe-result.json" >"$PROBE_JSON" 2>/dev/null || true
    if python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); assert isinstance(d, dict) and d.get("schema") == "dev.xenoid.stealth-runtime-probe/v1"' "$PROBE_JSON" 2>/dev/null; then
      RESULT_READY=1
      break
    fi
  fi
  sleep 0.5
done

if [[ "$RESULT_READY" != 1 ]]; then
  if [[ -n "$LOGCAT_SINCE" ]]; then
    "$ADB_BIN" -s "$ADB_TARGET" logcat -d -T "$LOGCAT_SINCE" -s XenoidStealthProbe:I AndroidRuntime:E >"$TMP/logcat.txt" 2>/dev/null || true
  else
    "$ADB_BIN" -s "$ADB_TARGET" logcat -d -t 30 -s XenoidStealthProbe:I AndroidRuntime:E >"$TMP/logcat.txt" 2>/dev/null || true
  fi
  emit_error "probe_timeout" "$(tail -n 30 "$TMP/logcat.txt" 2>/dev/null || true)"
  exit 1
fi

# Pull installed hardware-features XML and pm list features for verification.
"$ADB_BIN" -s "$ADB_TARGET" exec-out cat /system/etc/permissions/xenoid-hardware-features.xml >"$TMP/features.xml" 2>/dev/null || true
"$ADB_BIN" -s "$ADB_TARGET" shell pm list features >"$TMP/pm-features.txt" 2>/dev/null || true

set +e
REPORT="$(python3 - "$SCHEMA" "$INSTANCE" "$ADB_TARGET" "$PROBE_JSON" \
  "$UI_DUMP_JSON" "$UI_DUMP_OK" "$TAP_JSON" "$TAP_OK" "$READY_SEEN" \
  "$TMP/features.xml" "$TMP/pm-features.txt" <<'PY'
import json
import pathlib
import subprocess
import sys

(
    schema,
    instance,
    adb_target,
    probe_path,
    ui_dump_path,
    ui_dump_ok_raw,
    tap_path,
    tap_ok_raw,
    ready_seen_raw,
    features_xml_path,
    pm_features_path,
) = sys.argv[1:12]

ui_dump_ok = ui_dump_ok_raw == "1"
tap_ok = tap_ok_raw == "1"
ready_seen = ready_seen_raw == "1"

probe = json.loads(pathlib.Path(probe_path).read_text(encoding="utf-8"))
checks = {}
failed = []

def record(name, ok, detail):
    checks[name] = {"ok": bool(ok), "detail": detail}
    if not ok:
        failed.append(name)

ordinary = probe.get("ordinary") or {}
isolated = probe.get("isolated") or {}
ord_native = ordinary.get("native") or {}
iso_native = isolated.get("native") or {}

# 1. Ordinary & isolated UIDs
ord_uid = ord_native.get("uid", -1)
iso_uid = iso_native.get("uid", -1)
ord_app_id = ord_uid % 100000 if isinstance(ord_uid, int) and ord_uid >= 0 else -1
iso_app_id = iso_uid % 100000 if isinstance(iso_uid, int) and iso_uid >= 0 else -1
record(
    "uid_isolation",
    probe.get("ok") is True
    and isolated.get("ok") is True
    and 10000 <= ord_app_id < 90000
    and 90000 <= iso_app_id < 100000
    and ord_uid != iso_uid,
    {
        "ordinaryUid": ord_uid,
        "isolatedUid": iso_uid,
        "isolatedOk": isolated.get("ok"),
        "isolatedError": isolated.get("error"),
    },
)

# 2. Control-plane package hiding (dev.xenoid.daemon)
pkgs = ordinary.get("packages") or {}
record(
    "control_package_hidden",
    pkgs.get("controlPackageNameNotFound") is True
    and pkgs.get("controlPackageVisible") is False
    and pkgs.get("controlPackageListed") is False
    and pkgs.get("controlLauncherVisible") is False
    and isolated.get("controlPackageVisible") is False
    and isolated.get("controlLauncherVisible") is False,
    {
        "ordinary": pkgs,
        "isolatedVisible": isolated.get("controlPackageVisible"),
        "isolatedLauncherVisible": isolated.get("controlLauncherVisible"),
        "isolatedOutcome": isolated.get("packageCheckOutcome"),
    },
)

# 3. Properties (__system_property_foreach, find/get, and getprop)
expected_identity = {
    "ro.hardware": "raven",
    "ro.board.platform": "gs101",
    "ro.hardware.egl": "mali",
    "ro.hardware.vulkan": "mali",
    "ro.hardware.gralloc": "raven",
    "ro.hardware.graphics": "raven",
    "ro.hardware.audio": "raven",
    "ro.hardware.hwcomposer": "raven",
    "ro.hardware.audio.primary": "raven",
    "ro.hardware.camera": "raven",
    "ro.hardware.sensors": "raven",
    "ro.hardware.gnss": "raven",
    "ro.hardware.biometrics.fingerprint": "raven",
    "ro.debuggable": "0",
    "ro.build.type": "user",
    "ro.build.tags": "release-keys",
    "ro.build.selinux": "1",
    "ro.crypto.state": "encrypted",
    "ro.crypto.type": "file",
    "ro.opengles.version": "196610",
}
prop_failures = {}
for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
    p = nat.get("properties") or {}
    ident = p.get("identity") or {}
    mismatched_ident = {
        k: {"expected": v, "actual": ident.get(k)}
        for k, v in expected_identity.items()
        if ident.get(k) != v
    }
    if (
        p.get("enumeratedCount", 0) <= 0
        or p.get("leakedCount", -1) != 0
        or bool(p.get("hiddenVisible"))
        or bool(mismatched_ident)
    ):
        prop_failures[label] = {
            "enumeratedCount": p.get("enumeratedCount"),
            "leaked": p.get("leaked"),
            "hiddenVisible": p.get("hiddenVisible"),
            "identityMismatch": mismatched_ident,
        }
gp = ordinary.get("getprop") or {}
if gp.get("exitCode") != 0 or gp.get("lineCount", 0) <= 0 or gp.get("leakedCount", -1) != 0:
    prop_failures["getprop"] = gp
record(
    "properties_sanitized",
    not prop_failures,
    prop_failures if prop_failures else {
        "ordinaryEnumerated": (ord_native.get("properties") or {}).get("enumeratedCount"),
        "isolatedEnumerated": (iso_native.get("properties") or {}).get("enumeratedCount"),
        "getpropLines": gp.get("lineCount"),
    },
)

# 4. Raw getdents64 + libc readdir across /, /dev/socket, /data/local/tmp, /mnt/vendor
dir_failures = {}
for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
    dirs = nat.get("directories") or {}
    for key in ("root", "sockets", "staging", "mntVendor"):
        entry = dirs.get(key) or {}
        err = entry.get("errno")
        lerr = entry.get("libcErrno")
        ok = (
            err in (0, 13)
            and lerr in (0, 13)
            and (err != 0 or entry.get("complete") is True)
            and entry.get("hidden") == 0
            and entry.get("libcHidden") == 0
            and entry.get("tailLeaks") == 0
        )
        if not ok:
            dir_failures[f"{label}.{key}"] = entry
record(
    "raw_getdents64_clean",
    not dir_failures,
    dir_failures if dir_failures else {"surfaces": ["/", "/dev/socket", "/data/local/tmp", "/mnt/vendor"]},
)

# 5. Raw statx + libc statx on internal marker paths
statx_failures = {}
for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
    items = nat.get("statxHidden") or []
    if not items:
        statx_failures[label] = "missing_statx_results"
        continue
    for item in items:
        if item.get("rawErrno") != 2 or item.get("libcErrno") != 2:
            statx_failures[f"{label}:{item.get('path')}"] = item
record(
    "raw_statx_hidden",
    not statx_failures,
    statx_failures if statx_failures else {"checkedPaths": len(ord_native.get("statxHidden") or [])},
)

# 6. Raw SELinux & kernel syscall surfaces (ordinary vs isolated)
ord_ks = ord_native.get("kernelAndSelinux") or {}
iso_ks = iso_native.get("kernelAndSelinux") or {}
def xattr_domain_ok(ks, prefix):
    return (
        ks.get("selinuxXattrErrno") == 0
        and ks.get("selinuxXattrSize", 0) > 0
        and ks.get("selinuxXattrRead") == ks.get("selinuxXattrSize")
        and ks.get("selinuxXattrNulTerminated") is True
        and str(ks.get("selinuxXattrValue", "")).startswith(prefix)
    )

selinux_ok = (
    ord_ks.get("selinuxEnforceOpenErrno") == 13
    and ord_ks.get("selinuxPolicyversOpenErrno") == 13
    and ord_ks.get("selinuxEnforceAccessRErrno") == 13
    and (ord_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
    and str(ord_ks.get("attrCurrent", "")).startswith("u:r:untrusted_app")
    and xattr_domain_ok(ord_ks, "u:r:untrusted_app")
    and iso_ks.get("selinuxEnforceOpenErrno") == 13
    and iso_ks.get("selinuxEnforceAccessRErrno") == 13
    and (iso_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
    and str(iso_ks.get("attrCurrent", "")).startswith("u:r:isolated_app")
    and xattr_domain_ok(iso_ks, "u:r:isolated_app")
    and (iso_ks.get("procVersionStatx") or {}).get("rawErrno") == 13
    and iso_ks.get("procVersionOpenErrno") == 13
    and ord_ks.get("unameErrno") == 0
    and "5.10.107-android13" in str(ord_ks.get("unameRelease", ""))
    and ord_ks.get("unameMachine") == "aarch64"
    and ord_ks.get("iomemErrno") == 0
    and ord_ks.get("iomemHasMali") is True
    and ord_ks.get("iomemHasUfs") is True
    and ord_ks.get("iomemHasExynosUart") is True
    and ord_ks.get("iomemHasQualcomm") is False
)
record(
    "selinux_and_kernel_syscalls",
    selinux_ok,
    {"ordinary": ord_ks, "isolated": iso_ks},
)

# 7. Real EGL + GLES 3.2 & Vulkan Mali-G78 identity (ordinary mandatory; isolated zero-leak)
egl = ord_native.get("eglGles") or {}
vk = ord_native.get("vulkan") or {}
iso_gfx = isolated.get("graphics") or {}
iso_egl = iso_gfx.get("eglGles") or {}
iso_vk = iso_gfx.get("vulkan") or {}

def check_egl_ok(g):
    major = g.get("glMajor")
    minor = g.get("glMinor")
    version = str(g.get("glVersion", ""))
    glsl = str(g.get("glShadingLanguageVersion", ""))
    lower_ver = version.casefold()
    lower_glsl = glsl.casefold()
    banner_leaks = ("angle", "swiftshader", "google", "mesa", "emulator", "llvmpipe", "lavapipe")
    return (
        g.get("ok") is True
        and major == 3
        and minor in (1, 2)
        and g.get("es32ContextCreated") is (minor == 2)
        and g.get("eglVendor") == "ARM"
        and g.get("eglExtensionsForbidden") is False
        and g.get("glVendor") == "ARM"
        and g.get("glRenderer") == "Mali-G78"
        and version.startswith(f"OpenGL ES 3.{minor} v1.r32p1-")
        and glsl == f"OpenGL ES GLSL ES 3.{minor}0"
        and not any(tok in lower_ver or tok in lower_glsl for tok in banner_leaks)
        and g.get("procGlVendor") == "ARM"
        and g.get("procGlRenderer") == "Mali-G78"
        and not g.get("forbiddenExtensions")
    )

def check_vk_ok(v):
    expected_driver_ver = (32 << 22) | (1 << 12)
    return (
        v.get("ok") is True
        and v.get("deviceCount", 0) >= 1
        and v.get("vendorId") == 0x13B5
        and v.get("deviceId") == 0x90910010
        and v.get("deviceType") == 1
        and v.get("deviceName") == "Mali-G78"
        and v.get("driverVersion") == expected_driver_ver
        and v.get("procVendorId") == 0x13B5
        and v.get("procDeviceName") == "Mali-G78"
        and v.get("props2VendorId") == 0x13B5
        and v.get("props2DeviceName") == "Mali-G78"
        and "swiftshader" not in str(v.get("driverName", "")).casefold()
        and "swiftshader" not in str(v.get("driverInfo", "")).casefold()
    )

iso_egl_ok = (not iso_egl.get("ok")) or check_egl_ok(iso_egl)
iso_vk_ok = (not iso_vk.get("ok")) or check_vk_ok(iso_vk)
record(
    "graphics_egl_gles32_mali",
    check_egl_ok(egl) and iso_egl_ok,
    {"ordinary": egl, "isolated": iso_egl},
)
record(
    "graphics_vulkan_mali",
    check_vk_ok(vk) and iso_vk_ok,
    {"ordinary": vk, "isolated": iso_vk},
)

# 8. Two dynamic telemetry samples separated by >= 1500ms: freeram changes & 8-CPU Tensor interrupts advance
tel = ordinary.get("telemetryAndImu") or {}
s1 = tel.get("sample1") or {}
s2 = tel.get("sample2") or {}
gap_ms = float(tel.get("sampleGapMs", 0.0))

GIB = 1024 ** 3
si1 = s1.get("rawSysinfo") or {}
si2 = s2.get("rawSysinfo") or {}
li1 = s1.get("libcSysinfo") or {}
li2 = s2.get("libcSysinfo") or {}
mi1 = s1.get("meminfo") or {}
mi2 = s2.get("meminfo") or {}

def mem_sample_valid(si, li, mi):
    free_b = si.get("freeramBytes", 0)
    total_b = si.get("totalramBytes", 0)
    procs = si.get("procs", 0)
    libc_free_b = li.get("freeramBytes", 0)
    libc_total_b = li.get("totalramBytes", 0)
    mem_free_b = mi.get("memFreeKiB", 0) * 1024
    mem_total_b = mi.get("memTotalKiB", 0) * 1024
    return (
        si.get("errno") == 0
        and li.get("errno") == 0
        and mi.get("errno") == 0
        and total_b == 12 * GIB
        and libc_total_b == total_b
        and mem_total_b == total_b
        and int(2.9 * GIB) <= free_b <= int(4.4 * GIB)
        and 430 <= procs <= 540
        and abs(free_b - libc_free_b) <= 8192
        and abs(free_b - mem_free_b) <= 8192
    )

freeram_ok = (
    gap_ms >= 1500.0
    and mem_sample_valid(si1, li1, mi1)
    and mem_sample_valid(si2, li2, mi2)
    and si2.get("freeramBytes") != si1.get("freeramBytes")
)
record(
    "dynamic_sysinfo_freeram",
    freeram_ok,
    {
        "sampleGapMs": round(gap_ms, 1),
        "sample1FreeBytes": si1.get("freeramBytes"),
        "sample2FreeBytes": si2.get("freeramBytes"),
        "sample1MemFreeKiB": mi1.get("memFreeKiB"),
        "sample2MemFreeKiB": mi2.get("memFreeKiB"),
        "sample1Procs": si1.get("procs"),
        "sample2Procs": si2.get("procs"),
    },
)

irq1 = s1.get("interrupts") or {}
irq2 = s2.get("interrupts") or {}
expected_cpus = [f"CPU{i}" for i in range(8)]
required_irq_substrings = (
    "arch_timer",
    "exynos4210-uart",
    "14700000.ufs",
    "1c500000.mali",
    "sec_ts",
    "Rescheduling interrupts",
    "IRQ work interrupts",
)

def index_irqs(irq_obj):
    by_key = {}
    for row in irq_obj.get("rows") or []:
        key = f"{row.get('label', '')}:{row.get('desc', '')}"
        by_key[key] = row.get("counts") or []
    return by_key

rows1 = index_irqs(irq1)
rows2 = index_irqs(irq2)
irq_errors = []
if irq1.get("errno") != 0 or irq2.get("errno") != 0:
    irq_errors.append("interrupts_read_failed")
if irq1.get("cpus") != expected_cpus or irq2.get("cpus") != expected_cpus:
    irq_errors.append(f"cpu_header_mismatch:{irq1.get('cpus')}->{irq2.get('cpus')}")
if irq1.get("hasQualcommMarkers") or irq2.get("hasQualcommMarkers"):
    irq_errors.append("qualcomm_markers_present")
for needle in required_irq_substrings:
    match_keys = [k for k in rows1 if needle in k and k in rows2]
    if not match_keys:
        irq_errors.append(f"missing_irq_row:{needle}")
        continue
    key = match_keys[0]
    c1, c2 = rows1[key], rows2[key]
    if len(c1) != 8 or len(c2) != 8:
        irq_errors.append(f"irq_cpu_column_count:{key}")
    elif not all(c2[i] > c1[i] for i in range(8)):
        irq_errors.append(f"irq_not_monotonic:{key}:{c1}->{c2}")
record(
    "tensor_8cpu_monotonic_interrupts",
    not irq_errors,
    {"errors": irq_errors, "cpus": irq2.get("cpus"), "rowCount": len(rows2)},
)

# 9. Non-zero microphone PCM noise floor
audio = ordinary.get("audio") or {}
audio_ok = (
    audio.get("ok") is True
    and audio.get("samplesRead", 0) >= 4800
    and audio.get("nonZeroSamples", 0) > 0
    and audio.get("distinctValues", 0) >= 8
    and float(audio.get("rms", 0.0)) > 1.0
)
record("audio_mic_nonzero_rms", audio_ok, audio)

# 10. GNSS >= 10 satellites in fix
gnss = ordinary.get("gnss") or {}
gnss_ok = (
    gnss.get("ok") is True
    and gnss.get("satelliteCount", 0) >= 10
    and gnss.get("usedInFixCount", 0) >= 10
    and gnss.get("hasLocationFix") is True
)
record("gnss_satellites_in_fix", gnss_ok, gnss)

# 11. Fingerprint hardware detected
fp = ordinary.get("fingerprint") or {}
# BiometricManager.BIOMETRIC_SUCCESS == 0, BIOMETRIC_ERROR_NONE_ENROLLED == 11
fp_ok = (
    fp.get("featurePresent") is True
    and fp.get("managerPresent") is True
    and fp.get("hardwareDetected") is True
    and fp.get("biometricStrongStatus") in (0, 11)
)
record("fingerprint_hardware_detected", fp_ok, fp)

# 12. Camera2 FULL level + AF_STATE_FOCUSED_LOCKED + AE/AWB locks
cam = ordinary.get("camera") or {}
cam_ok = (
    cam.get("ok") is True
    and cam.get("isFullLevel") is True
    and cam.get("hardwareLevel") == 1
    and cam.get("aeLockAvailable") is True
    and cam.get("awbLockAvailable") is True
    and cam.get("sawActiveScan") is True
    and cam.get("sawFocusedLocked") is True
    and cam.get("lockedLensStationary") is True
    and cam.get("aeLocked") is True
    and cam.get("awbLocked") is True
    and cam.get("cancelAfState") == 0
    and cam.get("framesDelivered", 0) >= 1
)
record("camera2_full_and_af_lock", cam_ok, cam)

# 13. No active AccessibilityService (including after ./xenoid ui dump)
acc = ordinary.get("accessibility") or {}
ui_dump_doc = {}
if ui_dump_ok and pathlib.Path(ui_dump_path).is_file():
    try:
        ui_dump_doc = json.loads(pathlib.Path(ui_dump_path).read_text(encoding="utf-8"))
    except Exception:
        ui_dump_doc = {}
acc_ok = (
    ui_dump_ok
    and ui_dump_doc.get("ok") is True
    and ui_dump_doc.get("schema") == "dev.xenoid.ui-hierarchy/v1"
    and acc.get("managerEnabled") is False
    and acc.get("enabledServiceCount") == 0
    and acc.get("secureSetting", "") == ""
)
record(
    "no_accessibility_service",
    acc_ok,
    {"uiDumpOk": ui_dump_ok, "uiDumpSchema": ui_dump_doc.get("schema"), "accessibility": acc},
)

# 14. Touch-to-IMU correlated transient response
imu = tel.get("imu") or {}
base_az = float(imu.get("baselineAccelZPeak", 0.0))
base_az_rms = float(imu.get("baselineAccelZRms", 0.0))
tap_az = float(imu.get("tapAccelZPeak", 0.0))
base_gyro_rms = float(imu.get("baselineGyroRms", 0.0))
base_gyro_x_rms = float(imu.get("baselineGyroXRms", 0.0))
tap_gyro = float(imu.get("tapGyroPeak", 0.0))
tap_gyro_x = float(imu.get("tapGyroXPeak", 0.0))
accel_delta_ms = abs(float(imu.get("peakAccelDeltaMs", 9999.0)))
gyro_delta_ms = abs(float(imu.get("peakGyroDeltaMs", 9999.0)))
tap_doc = {}
if tap_ok and pathlib.Path(tap_path).is_file():
    try:
        tap_doc = json.loads(pathlib.Path(tap_path).read_text(encoding="utf-8"))
    except Exception:
        tap_doc = {}

imu_ok = (
    ready_seen
    and tap_ok
    and (tap_doc.get("ok") is True if tap_doc else True)
    and imu.get("touchEventReceived") is True
    and imu.get("baselineAccelSamples", 0) >= 5
    and imu.get("tapAccelSamples", 0) >= 5
    and imu.get("baselineGyroSamples", 0) >= 5
    and imu.get("tapGyroSamples", 0) >= 5
    and tap_az > max(base_az_rms * 5.0, base_az + 0.03)
    and tap_gyro > max(base_gyro_rms * 2.5, 0.0065)
    and tap_gyro_x > max(base_gyro_x_rms * 3.5, 0.0055)
    and accel_delta_ms <= 450.0
    and gyro_delta_ms <= 450.0
)
record(
    "touch_imu_response",
    imu_ok,
    {"readySeen": ready_seen, "tapCommandOk": tap_ok, "imu": imu},
)

# 15. Hardware features parity (app-side PackageManager + canonical smoke-hardware-features.py)
app_feats = ordinary.get("features") or {}
hw_proc = subprocess.run(
    [
        sys.executable,
        "scripts/smoke-hardware-features.py",
        "--contract",
        features_xml_path,
        "--pm-features",
        pm_features_path,
    ],
    text=True,
    capture_output=True,
    timeout=15,
)
hw_doc = {}
if hw_proc.stdout.strip():
    try:
        hw_doc = json.loads(hw_proc.stdout.strip())
    except json.JSONDecodeError:
        hw_doc = {"raw": hw_proc.stdout.strip()}

record(
    "hardware_features_parity",
    not (app_feats.get("missing") or [])
    and not (app_feats.get("presentForbidden") or [])
    and hw_proc.returncode == 0
    and hw_doc.get("ok") is True,
    {
        "appMissing": app_feats.get("missing"),
        "appForbidden": app_feats.get("presentForbidden"),
        "contractCheck": hw_doc,
        "contractStderr": hw_proc.stderr.strip(),
    },
)

report = {
    "ok": not failed,
    "schema": schema,
    "instance": instance,
    "adbTarget": adb_target,
    "ordinaryUid": ord_uid,
    "isolatedUid": iso_uid,
    "failedChecks": failed,
    "checks": checks,
}
print(json.dumps(report, indent=2, sort_keys=False))
sys.exit(0 if report["ok"] else 1)
PY
)"
EXIT_CODE=$?
set -e

if [[ -n "$OUT_PATH" ]]; then
  mkdir -p "$(dirname "$OUT_PATH")"
  printf '%s\n' "$REPORT" > "$OUT_PATH"
fi
printf '%s\n' "$REPORT"
exit "$EXIT_CODE"
