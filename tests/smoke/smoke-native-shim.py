#!/usr/bin/env python3
"""Host contract for the minimal kernel-coherent xenoid_shim library."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
NM = shutil.which("nm")
if not CC:
    print(json.dumps({"ok": False, "error": "host C compiler not found"}))
    sys.exit(1)

FORBIDDEN_EXPORTS = {
    "open", "openat", "__open_2", "__openat_2", "open64", "openat64",
    "access", "faccessat", "stat", "fstatat", "newfstatat", "__newfstatat",
    "__fstatat", "statx", "fstatat64", "__stat64", "__lstat64", "lstat",
    "readlink", "readlinkat", "readdir", "getdents64", "connect",
    "dlopen", "android_dlopen_ext", "dl_iterate_phdr",
    "prctl", "pthread_getname_np", "sched_getaffinity", "getauxval",
    "statfs", "statfs64", "fstatfs", "fstatfs64", "uname",
}

PROBE_SOURCE = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sysinfo.h>
#endif

typedef long (*sysconf_probe_t)(int);
typedef int (*property_get_probe_t)(const char *, char *);

int main(void) {
  void *h = dlopen(getenv("XENOID_SHIM_SO"), RTLD_NOW | RTLD_GLOBAL);
  if (!h) { printf("dlopen_error=%s\n", dlerror()); return 2; }
  sysconf_probe_t xsysconf = (sysconf_probe_t)dlsym(h, "sysconf");
  property_get_probe_t xprop = (property_get_probe_t)dlsym(h, "__system_property_get");
  if (!xsysconf || !xprop) { printf("dlsym_error=%s\n", dlerror()); return 3; }

  printf("ld_preload=%s\n", getenv("LD_PRELOAD") ? getenv("LD_PRELOAD") : "");
  printf("cpus=%ld,%ld\n", xsysconf(_SC_NPROCESSORS_CONF), xsysconf(_SC_NPROCESSORS_ONLN));
#ifdef __linux__
  struct sysinfo native = {0};
  if (sysinfo(&native) != 0) return 4;
  long unit = getpagesize();
  printf("sysconf_pages_consistent=%d\n",
         xsysconf(_SC_PHYS_PAGES) ==
             (long)((unsigned long long)native.totalram * native.mem_unit / (unsigned long long)unit) &&
         llabs(xsysconf(_SC_AVPHYS_PAGES) -
               (long long)((unsigned long long)native.freeram * native.mem_unit / (unsigned long long)unit)) < 4096);
#endif
  char crypto_state[96] = {0}, crypto_type[96] = {0};
  int crypto_state_len = xprop("ro.crypto.state", crypto_state);
  int crypto_type_len = xprop("ro.crypto.type", crypto_type);
  printf("crypto=%d:%s,%d:%s\n", crypto_state_len, crypto_state, crypto_type_len, crypto_type);

  char adb[96] = {0}, board[96] = {0};
  xprop("service.adb.tcp.port", adb);
  xprop("ro.product.board", board);
  printf("policy_board=%s adb=%s\n", board, adb);
  return 0;
}
'''

with tempfile.TemporaryDirectory() as td:
    t = pathlib.Path(td)
    (t / "probe.c").write_text(PROBE_SOURCE, encoding="ascii")
    shim = t / "libxenoid_shim-host.so"
    build = subprocess.run(
        [
            CC, "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
            "-DXENOID_HOST_TEST", "-DXENOID_ENABLE_PROPERTY_GET",
            "-o", str(shim),
            str(ROOT / "native/xenoid-shim/xenoid_shim.c"),
            str(ROOT / "native/xenoid-hide/xenoid_policy.c"),
            "-ldl", "-pthread",
        ],
        text=True,
        capture_output=True,
    )
    if build.returncode != 0:
        print(json.dumps({"ok": False, "stage": "build-host-shim", "stderr": build.stderr}))
        sys.exit(1)

    exported: set[str] = set()
    if NM:
        nm_proc = subprocess.run([NM, "-g", "--defined-only", str(shim)], text=True, capture_output=True)
        for line in nm_proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                sym = parts[-1].lstrip("_")
                if parts[-1] in FORBIDDEN_EXPORTS:
                    exported.add(parts[-1])
                elif sym in FORBIDDEN_EXPORTS and sys.platform == "darwin":
                    exported.add(sym)

    exe = t / "probe"
    subprocess.check_call([CC, "-U_FORTIFY_SOURCE", "-O0", str(t / "probe.c"), "-o", str(exe)])

    env = os.environ.copy()
    env.update({
        "XENOID_SHIM_SO": str(shim),
        "XENOID_TEST_FORCE_APP_UID": "1",
        "LD_PRELOAD": "/tmp/should-be-scrubbed.so",
    })
    run = subprocess.run([str(exe)], text=True, capture_output=True, env=env, timeout=10)
    out = run.stdout

    cpu_counts = out.split("cpus=", 1)[1].split("\n", 1)[0].split(",") if "cpus=" in out else []
    checks = {
        "no_diverging_exports": not exported,
        "ld_preload_scrubbed": "ld_preload=\n" in out,
        "cpu_count_real": len(cpu_counts) == 2 and all(int(v) > 0 for v in cpu_counts) and int(cpu_counts[0]) >= int(cpu_counts[1]),
        "app_crypto_surface": "crypto=9:encrypted,4:file\n" in out,
        "memory_pages_from_kernel": sys.platform != "linux" or "sysconf_pages_consistent=1\n" in out,
    }

    privileged_env = env.copy()
    privileged_env.pop("XENOID_TEST_FORCE_APP_UID", None)
    privileged_run = subprocess.run(
        [str(exe)], text=True, capture_output=True, env=privileged_env, timeout=10
    )
    privileged_checks = {
        "privileged_crypto_unmodified": "crypto=0:,0:\n" in privileged_run.stdout,
    }

    fixture = t / "policy.json"
    fixture.write_text(
        json.dumps({
            "schema": "dev.xenoid.hide/v1",
            "hideRoot": False,
            "hideFrida": False,
            "hideHookFrameworks": False,
            "hideAdb": False,
            "propertyOverrides": {"ro.product.board": "example-board"},
            "packageDenylist": [],
            "processNameDenylist": [],
            "tcpPortDenylist": [4660],
        }),
        encoding="ascii",
    )
    policy_run = subprocess.run(
        [str(exe)],
        text=True,
        capture_output=True,
        env={**env, "XENOID_TEST_POLICY_PATH": str(fixture)},
        timeout=10,
    )
    checks["loaded_policy_controls_properties"] = (
        policy_run.returncode == 0 and "policy_board=example-board adb=\n" in policy_run.stdout
    )

    ok = (
        run.returncode == 0
        and all(checks.values())
        and privileged_run.returncode == 0
        and all(privileged_checks.values())
    )
    print(
        json.dumps(
            {
                "ok": ok,
                "forbiddenExports": sorted(exported),
                "checks": checks,
                "privilegedChecks": privileged_checks,
                "stdout": out,
                "privilegedStdout": privileged_run.stdout,
                "stderr": run.stderr + privileged_run.stderr,
            },
            indent=2,
        )
    )
    sys.exit(0 if ok else 1)
