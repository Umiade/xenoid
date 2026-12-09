#!/usr/bin/env python3
from __future__ import annotations
import json, pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]
profile = json.loads((ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text())

def input_record_checks():
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host C compiler unavailable")
    source = (ROOT / "native/xenoid-hide/xenoid_overlay.c").read_text()
    source = source.replace("#include <sys/system_properties.h>",
        "static int __system_property_get(const char *key, char *value) { (void)key; value[0] = 0; return 0; }")
    if sys.platform == "darwin":
        source = source.replace("#include <sys/mount.h>", "")
        source = source.replace("#include <sys/sysmacros.h>", "")
    fixture = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <sys/mount.h>
#if defined(__APPLE__)
#define CLOCK_BOOTTIME CLOCK_MONOTONIC_RAW
#define MS_BIND 4096
#define MS_REC 16384
#define MS_PRIVATE (1U << 18)
#define MNT_DETACH MNT_FORCE
#endif
static int fixture_mount(const char *, const char *, const char *, unsigned long, const void *);
static int fixture_umount(const char *, int);
#define mount fixture_mount
#define umount2 fixture_umount
#define main overlay_program
__SOURCE__
#undef main
#undef mount
#undef umount2
static int fixture_mount(const char *s, const char *t, const char *f, unsigned long flags, const void *data) {
    (void)s; (void)t; (void)f; (void)flags; (void)data; abort();
}
static int fixture_umount(const char *t, int flags) { (void)t; (void)flags; abort(); }
int main(void) {
    const char *host = "N: Name=\"host keyboard\"\nS: Sysfs=/devices/virtual/input/input1\nH: Handlers=kbd event0 \n\n";
    const char *touch = "N: Name=\"sec_touchscreen\"\nS: Sysfs=/devices/virtual/input/input83\nH: Handlers=mouse0 event42 \n\n";
    const char *keys = "N: Name=\"gpio-keys\"\nS: Sysfs=/devices/virtual/input/input96\nH: Handlers=kbd event57 \n\n";
    char kernel[1024], body[1024];
    snprintf(kernel, sizeof(kernel), "%s%s%s", host, touch, keys);
    struct input_event_ref events[2] = {{"event42", "input83"}, {"event57", "input96"}};
    assert(collect_input_proc_records(kernel, events, 2, body, sizeof(body)) == 0);
    char expected[1024];
    snprintf(expected, sizeof(expected), "%s%s", touch, keys);
    assert(!strcmp(body, expected));
    snprintf(events[0].event, sizeof(events[0].event), "event4");
    assert(collect_input_proc_records(kernel, events, 2, body, sizeof(body)) == -1 && errno == ENODEV);
    snprintf(events[0].event, sizeof(events[0].event), "event42");
    snprintf(events[0].sysname, sizeof(events[0].sysname), "input96");
    assert(collect_input_proc_records(kernel, events, 2, body, sizeof(body)) == -1 && errno == ENODEV);
    snprintf(events[0].sysname, sizeof(events[0].sysname), "input83");
    assert(collect_input_proc_records(kernel, events, 2, body, 16) == -1 && errno == EOVERFLOW);
    assert(collect_input_proc_records("", events, 2, body, sizeof(body)) == -1 && errno == ENODEV);
    assert(numeric_name("event42", "event") && !numeric_name("event42junk", "event"));
    assert(ensure_dir(OVERLAY_DIR) == 0);
    const char *stage = OVERLAY_DIR "/proc_bus_input_devices";
    assert(write_text(stage, "stale device record\n") == 0);
    assert(overlay_input_devices(0) == -1 && errno == ENOENT);
    struct stat st;
    assert(stat(stage, &st) == 0 && st.st_size == 0);
    assert(write_text(OVERLAY_ROOT "/input_events", "event42junk input83\n") == 0);
    assert(write_text(stage, "stale device record\n") == 0);
    assert(overlay_input_devices(0) == -1 && errno == EINVAL);
    assert(stat(stage, &st) == 0 && st.st_size == 0);
    puts("input_records=ok");
}
'''.replace("__SOURCE__", source)
    with tempfile.TemporaryDirectory(prefix="xenoid-input-records-") as temporary:
        executable = pathlib.Path(temporary) / "input-records"
        subprocess.run(
            [compiler, "-std=gnu11", "-O2", "-I", str(ROOT / "native/xenoid-hide"),
             "-x", "c", "-", str(ROOT / "native/xenoid-hide/xenoid_power_supply.c"),
             f'-DOVERLAY_ROOT="{temporary}"',
             "-o", str(executable)],
            input=fixture, text=True, check=True, capture_output=True, timeout=8,
        )
        result = subprocess.run([str(executable)], check=True, text=True, capture_output=True, timeout=2)
        return result.stdout == "input_records=ok\n"
checks = {
    "profile_input_name": profile.get("input", {}).get("name") == "sec_touchscreen",
    "owned_event_records_without_fallback": input_record_checks(),
}
out = {"ok": all(checks.values()), "checks": checks}
print(json.dumps(out, indent=2))
sys.exit(0 if out["ok"] else 1)
