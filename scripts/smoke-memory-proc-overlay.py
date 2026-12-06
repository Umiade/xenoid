#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.backend import RuntimeManager
PROFILE = json.loads((ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text())
IMPORTER = ROOT / "scripts/import-pixel-template.py"


def import_profile(profile: dict[str, object]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="xenoid-memory-profile-") as temporary:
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


MODEL_PROBE = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "xenoid_telemetry.h"

static void section(void *context, const char *name, unsigned long long kib) {
    (void)context;
    printf("%s %llu kB\n", name, kib);
}

int main(void) {
    const unsigned long long total = XENOID_MEMORY_TOTAL_BYTES / XENOID_MEMORY_PAGE_BYTES;
    const unsigned long long base = 123456;
    struct xenoid_memory_history history = {0}, sibling = {0};
    xenoid_update_memory_sample(&history, 32, base, total, 0);
    struct xenoid_memory_sample first = history.sample;
    xenoid_update_memory_sample(&history, 32, base * 16, total, 0);
    assert(history.sample.free_pages == first.free_pages);
    xenoid_update_memory_sample(&history, 33, base, total, 0);
    assert(history.sample.free_pages == first.free_pages + 1);
    for (unsigned long long tick = 34; tick < 4096; tick++) {
        unsigned long long previous = history.sample.free_pages;
        xenoid_update_memory_sample(&history, tick, tick < 2048 ? base * 60 : 0, total, 0);
        const struct xenoid_memory_sample *s = &history.sample;
        assert(s->free_pages >= (total * 29 + 119) / 120 && s->free_pages <= total * 44 / 120);
        assert(s->available_pages >= (total * 58 + 119) / 120 && s->available_pages <= total * 76 / 120);
        assert(s->free_pages + s->cached_pages == s->available_pages);
        assert(s->free_pages <= previous + 1 && previous <= s->free_pages + 1);
        assert(s->procs >= 430 && s->procs <= 540);
        if (tick == 2047) assert(s->free_pages < first.free_pages);
    }
    assert(history.sample.free_pages > first.free_pages);
    xenoid_update_memory_sample(&sibling, 4095, base * 60, total / 2, 1ULL << 30);
    assert(sibling.sample.free_pages < history.sample.free_pages);
    assert(sibling.sample.swap_bytes == 1ULL << 30 && history.sample.swap_bytes == 0);
    assert(xenoid_memory_profile_valid(XENOID_MEMORY_TOTAL_BYTES, 1024));
    assert(!xenoid_memory_profile_valid(XENOID_MEMORY_TOTAL_BYTES + 1, 0));
    assert(!xenoid_memory_profile_valid(XENOID_MEMORY_TOTAL_BYTES, 1023));
    printf("sample %llu %llu %llu %u\n", history.sample.total_pages * XENOID_MEMORY_PAGE_BYTES,
           history.sample.free_pages * XENOID_MEMORY_PAGE_BYTES,
           history.sample.available_pages * XENOID_MEMORY_PAGE_BYTES, history.sample.procs);
    xenoid_emit_meminfo(&history.sample, section, NULL);

    const unsigned int seed = xenoid_boot_seed("instance-one\n");
    const unsigned int other = xenoid_boot_seed("instance-two\n");
    for (unsigned int soft = 0; soft <= 1; soft++) {
        const struct xenoid_irq_row *table = soft ? xenoid_gs101_softirqs : xenoid_gs101_irqs;
        size_t count = soft ? sizeof(xenoid_gs101_softirqs) / sizeof(*table) :
                              sizeof(xenoid_gs101_irqs) / sizeof(*table);
        for (size_t i = 0; i < count; i++) {
            int diversified = 0, cpu_weighted = 0;
            unsigned long long cpu0 = xenoid_irq_count(&table[i], seed, 0, 100000);
            for (unsigned int cpu = 0; cpu < XENOID_RAVEN_CPUS; cpu++) {
                unsigned long long idle = xenoid_irq_count(&table[i], seed, cpu, 100000);
                unsigned long long later = xenoid_irq_count(&table[i], seed, cpu, 101500);
                assert(table[i].per_second ? later > idle : later == 0 && idle == 0);
                cpu_weighted |= idle != cpu0;
                diversified |= idle != xenoid_irq_count(&table[i], other, cpu, 100000);
            }
            if (table[i].per_second) assert(diversified && cpu_weighted);
        }
    }
    return 0;
}
'''


def native_model_checks() -> tuple[dict[str, bool], str]:
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        return {"telemetry_model": False}, "host C compiler not found"
    with tempfile.TemporaryDirectory(prefix="xenoid-telemetry-") as temporary:
        executable = pathlib.Path(temporary) / "model"
        build = subprocess.run(
            [compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c",
             "-I", str(ROOT / "native/xenoid-kmod"), "-o", str(executable), "-"],
            input=MODEL_PROBE, text=True, capture_output=True, timeout=5,
        )
        if build.returncode:
            return {"telemetry_model": False}, build.stderr
        result = subprocess.run([str(executable)], cwd=temporary, text=True, capture_output=True, timeout=5)
        if result.returncode:
            return {"telemetry_model": False}, result.stderr
    sample, *record = result.stdout.splitlines()
    _, total, free, available, processes = sample.split()
    fields = {key[:-1]: int(value) for key, value, unit in map(str.split, record) if unit == "kB"}
    return {
        "irq_and_memory_samples": True,
        "meminfo_matches_sysinfo_bytes": (
            fields["MemTotal"] * 1024 == int(total) == PROFILE["memory"]["totalBytes"]
            and fields["MemFree"] * 1024 == int(free)
            and fields["MemAvailable"] * 1024 == int(available)
            and fields["MemAvailable"] == fields["MemFree"] + fields["Cached"]
            and 430 <= int(processes) <= 540
        ),
        "meminfo_breakdown": (
            fields["Active"] == fields["Active(anon)"] + fields["Active(file)"]
            and fields["Inactive"] == fields["Inactive(anon)"] + fields["Inactive(file)"]
            and fields["Committed_AS"] <= fields["CommitLimit"]
        ),
    }, ""

bad_profile = copy.deepcopy(PROFILE)
bad_profile["memory"]["totalBytes"] += 1
canonical_import = import_profile(PROFILE)
rejected_import = import_profile(bad_profile)
manager = object.__new__(RuntimeManager)
manager._engine_host_shell = lambda *_args, **_kwargs: subprocess.CompletedProcess(
    [],
    0,
    stdout="MemTotal:        8388608 kB\nMemAvailable:     262144 kB\n",
    stderr="",
)
pressure_status = manager.runtime_memory_status({"State": {"OOMKilled": False}})
oom_status = manager.runtime_memory_status({"State": {"OOMKilled": True}})
model_checks, model_error = native_model_checks()
checks = {
    "canonical_import": canonical_import.returncode == 0,
    "rejects_byte_kib_mismatch": rejected_import.returncode != 0
    and "totalBytes must equal totalKiB" in (rejected_import.stdout + rejected_import.stderr),
    **model_checks,
    "host_pressure_warns_without_failing": pressure_status.get("ok") is True
    and pressure_status.get("pressure") is True
    and "warning" in pressure_status,
    "oom_is_diagnostic_failure": oom_status.get("ok") is False
    and oom_status.get("error") == "runtime_oom_killed",
}
out = {
    "ok": all(checks.values()),
    "checks": checks,
    **({"modelError": model_error} if model_error else {}),
    "canonicalImport": canonical_import.stdout,
    "rejectedImport": rejected_import.stderr,
}
print(json.dumps(out, indent=2))
sys.exit(0 if out["ok"] else 1)
