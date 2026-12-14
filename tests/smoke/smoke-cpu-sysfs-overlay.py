#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROFILE = json.loads((ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text())
IMPORTER = ROOT / "scripts/import-pixel-template.py"


def import_profile(profile: dict[str, object]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="xenoid-cpu-profile-") as temporary:
        root = pathlib.Path(temporary)
        source = root / "source.json"
        output = root / "output"
        source.write_text(json.dumps(profile))
        return subprocess.run(
            [sys.executable, str(IMPORTER), str(source), "--out-dir", str(output), "--overwrite"],
            text=True,
            capture_output=True,
            cwd=ROOT,
        )


def overlay_cpu_checks() -> dict[str, bool]:
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host C compiler unavailable")
    with tempfile.TemporaryDirectory(prefix="xenoid-cpu-owner-") as temporary:
        root = pathlib.Path(temporary)
        cpuinfo = root / "kernel-cpuinfo"
        cpuinfo.write_text("processor : 9\nFeatures\t: fp asimd aes hypervisor afp rpres bf16 crc32\n")
        source = (ROOT / "native/xenoid-hide/xenoid_overlay.c").read_text()
        source = source.replace("#include <sys/system_properties.h>",
            "static int __system_property_get(const char *key, char *value) { (void)key; value[0] = 0; return 0; }")
        if sys.platform == "darwin":
            source = source.replace("#include <sys/mount.h>", "")
            source = source.replace("#include <sys/sysmacros.h>", "")
        source = source.replace('"/proc/cpuinfo"', json.dumps(str(cpuinfo)))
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
    struct cpu_profile_view view;
    load_cpu_profile(&view);
    assert(compute_midr_el1(&view, 0) == 0x00000000412fd050ULL);
    assert(compute_midr_el1(&view, 4) == 0x00000000414fd0b0ULL);
    assert(compute_midr_el1(&view, 6) == 0x00000000411fd440ULL);
    char *features = read_cpu_features(view.allowed_features);
    assert(features && !strcmp(features, "fp asimd aes crc32"));
    FILE *out = tmpfile();
    assert(out && write_cpuinfo(out, "2,5-6,9\n", features, &view) == 0);
    rewind(out);
    char line[512];
    const unsigned int expected[] = {2, 5, 6, 9};
    unsigned int index = 0, feature_rows = 0;
    while (fgets(line, sizeof(line), out)) {
        unsigned int cpu;
        if (sscanf(line, "processor : %u", &cpu) == 1) {
            assert(index < 4 && cpu == expected[index++]);
        }
        if (!strncmp(line, "Features", 8)) {
            assert(!strcmp(line, "Features\t: fp asimd aes crc32\n"));
            feature_rows++;
        }
    }
    assert(index == 4 && feature_rows == 4);
    fclose(out);
    const char *invalid[] = {"", "0-", "2-1", "0,", "0,1junk"};
    for (unsigned int i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        out = tmpfile();
        assert(out && write_cpuinfo(out, invalid[i], features, &view) == -1 && errno == EINVAL);
        fclose(out);
    }
    out = tmpfile();
    assert(out && write_cpuinfo(out, "65\n", NULL, &view) == 0);
    rewind(out);
    while (fgets(line, sizeof(line), out)) assert(strncmp(line, "Features", 8));
    fclose(out);
    free(features);
    puts("cpu_owner=ok");
}
'''.replace("__SOURCE__", source)
        executable = root / "cpu-owner"
        subprocess.run(
            [compiler, "-std=gnu11", "-O2", "-I", str(ROOT / "native/xenoid-hide"),
             "-x", "c", "-", str(ROOT / "native/xenoid-hide/xenoid_power_supply.c"),
             "-o", str(executable)],
            input=fixture, text=True, check=True, capture_output=True, timeout=8,
        )
        result = subprocess.run([str(executable)], check=True, text=True, capture_output=True, timeout=2)
        return {"native_cpu_indices_and_features": result.stdout == "cpu_owner=ok\n"}

cores = PROFILE["cpu"]["cores"]
cluster_views = [
    (core["part"], core["model"], core["minimumFrequencyKhz"], core["maximumFrequencyKhz"])
    for core in cores
]
bad_profile = copy.deepcopy(PROFILE)
bad_profile["cpu"]["cores"][5]["maximumFrequencyKhz"] += 1
canonical_import = import_profile(PROFILE)
rejected_import = import_profile(bad_profile)

checks = {
    "canonical_import": canonical_import.returncode == 0,
    "rejects_cluster_mismatch": rejected_import.returncode != 0
    and "cluster values are inconsistent" in (rejected_import.stdout + rejected_import.stderr),
    "eight_contiguous_cores": [core["processor"] for core in cores] == list(range(8)),
    "raven_cluster_shape": cluster_views[:4] == [("0xd05", "Cortex-A55", 300000, 1800000)] * 4
    and cluster_views[4:6] == [("0xd0b", "Cortex-A76", 400000, 2253000)] * 2
    and cluster_views[6:] == [("0xd44", "Cortex-X1", 500000, 2802000)] * 2,
    **overlay_cpu_checks(),
}
out = {
    "ok": all(checks.values()),
    "checks": checks,
    "canonicalImport": canonical_import.stdout,
    "rejectedImport": rejected_import.stdout,
    "rejectedImportStderr": rejected_import.stderr,
}
print(json.dumps(out, indent=2))
sys.exit(0 if out["ok"] else 1)
