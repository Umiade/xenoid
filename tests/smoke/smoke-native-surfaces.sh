#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
source "$ROOT/scripts/android-sdk-root.sh"
INSTANCE_ARG=""
if [[ "${1:-}" == "--instance" ]]; then
  [[ $# -ge 2 ]] || { echo '{"ok":false,"error":"invalid_arguments"}'; exit 2; }
  INSTANCE_ARG="$2"
  export XENOID_INSTANCE="$2"
  shift 2
fi
ADB_TARGET="$(python3 "$ROOT/scripts/verify-adb-instance.py" ${INSTANCE_ARG:+--instance "$INSTANCE_ARG"})" || {
  echo '{"ok":false,"error":"adb_instance_unavailable"}'
  exit 1
}
ADB_BIN="$(python3 - <<'PY'
import sys; sys.path.insert(0, 'src')
from xenoid.util import which
print(which('adb') or 'adb')
PY
)"
XENOID_BIN="$ROOT/xenoid"
[[ -x "$XENOID_BIN" ]] || XENOID_BIN="$ROOT/bin/xenoid"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
RUNTIME_ABI="$("$ADB_BIN" -s "$ADB_TARGET" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r' || true)"
case "$RUNTIME_ABI" in
  *arm64*|*aarch64*) TOOL=aarch64-linux-android21-clang ;;
  *) TOOL=x86_64-linux-android21-clang ;;
esac
NDK="$(xenoid_ndk_require "$SDK")" || { echo '{"ok":false,"error":"Android NDK not found"}'; exit 1; }
BIN="$(xenoid_ndk_tool "$NDK" "$TOOL")" || { echo "{\"ok\":false,\"error\":\"$TOOL clang not found\"}"; exit 1; }
TMP="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-native-surfaces.XXXXXX")"
REMOTE_BIN="/data/local/tmp/surfaces-smoke-probe"
cleanup() {
  "$ADB_BIN" -s "$ADB_TARGET" shell "rm -f '$REMOTE_BIN'" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

cat > "$TMP/surfaces.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

static int bad = 0;
static void check(int cond, const char *name, const char *detail) {
  printf("%s=%s %s\n", name, cond ? "ok" : "bad", detail ? detail : "");
  if (!cond) bad = 1;
}
static int online_cpu_mask(cpu_set_t *mask) {
  FILE *file = fopen("/sys/devices/system/cpu/online", "r");
  char line[4096], *p, *end;
  CPU_ZERO(mask);
  if (!file) return -1;
  int read_ok = fgets(line, sizeof(line), file) != NULL;
  fclose(file);
  if (!read_ok) return -1;
  p = line;
  do {
    long first, last;
    if (*p < '0' || *p > '9') return -1;
    first = last = strtol(p, &end, 10);
    if (*end == '-') {
      p = end + 1;
      if (*p < '0' || *p > '9') return -1;
      last = strtol(p, &end, 10);
    }
    if (first < 0 || last < first || last >= CPU_SETSIZE) return -1;
    for (long cpu = first; cpu <= last; cpu++) CPU_SET(cpu, mask);
    p = end;
  } while (*p == ',' && ++p);
  return *p == 0 || !strcmp(p, "\n") ? 0 : -1;
}
static int configured_cpu_count(void) {
  DIR *directory = opendir("/sys/devices/system/cpu");
  if (!directory) return -1;
  int count = 0;
  struct dirent *entry;
  while ((entry = readdir(directory))) {
    unsigned int cpu;
    char extra;
    if (entry->d_type == DT_DIR && sscanf(entry->d_name, "cpu%u%c", &cpu, &extra) == 1) count++;
  }
  closedir(directory);
  return count;
}
static int proc_cpu_sample(const char *path, cpu_set_t *mask, unsigned long long *counter) {
  FILE *file = fopen(path, "r");
  if (!file) return -1;
  char *line = NULL;
  size_t capacity = 0;
  CPU_ZERO(mask);
  *counter = 0;
  while (getline(&line, &capacity, file) >= 0) {
    unsigned int cpu;
    unsigned long long value;
    if (line[0] == 'c' && line[1] == 'p' && line[2] == 'u' &&
        line[3] >= '0' && line[3] <= '9' && sscanf(line + 3, "%u ", &cpu) == 1) {
      if (cpu >= CPU_SETSIZE) { free(line); fclose(file); return -1; }
      CPU_SET(cpu, mask);
    } else if (!strncmp(line, "cpu ", 4)) {
      char *p = line + 4, *end;
      for (int field = 0; field < 8; field++) {
        value = strtoull(p, &end, 10);
        if (end == p) { free(line); fclose(file); return -1; }
        if (field != 4) *counter += value; /* iowait can decrease. */
        p = end;
      }
    } else if (sscanf(line, "timestamp %llu", &value) == 1) {
      *counter = value;
    }
  }
  int error = ferror(file);
  free(line);
  fclose(file);
  return error || CPU_COUNT(mask) == 0 ? -1 : 0;
}
static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size; (void)data;
  const char *n = info->dlpi_name ? info->dlpi_name : "";
  if (strstr(n, "xenoid") || strstr(n, "frida") || strstr(n, ".fs64")) bad = 1;
  return 0;
}
int main(void) {
  check(geteuid() == 0, "maintenance_context", "authenticated root required before app UID drop");
  if (geteuid() == 0) {
    struct statfs libc_sf = {0}, raw_sf = {0}, fd_sf = {0};
    int fd = open("/data", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check(statfs("/data", &libc_sf) == 0 && syscall(SYS_statfs, "/data", &raw_sf) == 0 &&
          fd >= 0 && syscall(SYS_fstatfs, fd, &fd_sf) == 0 &&
          libc_sf.f_type == 0xef53 && raw_sf.f_type == libc_sf.f_type && fd_sf.f_type == libc_sf.f_type &&
          raw_sf.f_blocks == libc_sf.f_blocks && fd_sf.f_blocks == libc_sf.f_blocks &&
          memcmp(&raw_sf.f_fsid, &libc_sf.f_fsid, sizeof(raw_sf.f_fsid)) == 0 &&
          memcmp(&fd_sf.f_fsid, &libc_sf.f_fsid, sizeof(fd_sf.f_fsid)) == 0,
          "maintenance_ext4", "libc/raw/FD backing filesystem agrees");
    if (fd >= 0) close(fd);
  }
  if (geteuid() == 0) {
    if (setresgid(10000, 10000, 10000) != 0 || setresuid(10000, 10000, 10000) != 0) {
      printf("drop_uid=bad errno=%d\n", errno);
      return 1;
    }
    (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
  }
  void *h1 = dlopen("/apex/com.android.runtime/lib64/bionic/libm.so", RTLD_NOW);
  void *h2 = dlopen("/data/system/.core/svc.bin", RTLD_NOW);
  check(h1 != 0, "dlopen_normal", "libm");
  check(h2 == 0, "dlopen_hidden", "core");
  if (h1) dlclose(h1);
  if (h2) dlclose(h2);

  dl_iterate_phdr(phdr_cb, 0);
  check(!bad, "dl_iterate_phdr", "no hidden libs");

  prctl(PR_SET_NAME, "worker-probe", 0, 0, 0);
  char nm[16] = {0}, comm[32] = {0};
  prctl(PR_GET_NAME, nm, 0, 0, 0);
  int cfd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
  if (cfd >= 0) {
    ssize_t cn = read(cfd, comm, sizeof(comm) - 1);
    close(cfd);
    if (cn > 0) {
      comm[cn] = 0;
      comm[strcspn(comm, "\r\n")] = 0;
    }
  }
  check(strcmp(nm, "worker-probe") == 0 && strcmp(comm, "worker-probe") == 0, "prctl_name_coherent", nm);

  long configured = sysconf(_SC_NPROCESSORS_CONF), online = sysconf(_SC_NPROCESSORS_ONLN);
  cpu_set_t online_mask, libc_aff, raw_aff, intersection, original;
  int online_ok = online_cpu_mask(&online_mask) == 0;
  check(configured == configured_cpu_count() && configured >= online && online > 0 &&
        online_ok && online == CPU_COUNT(&online_mask), "sysconf_cpu", "kernel configured/online sets");

  CPU_ZERO(&libc_aff);
  CPU_ZERO(&raw_aff);
  int lrc = sched_getaffinity(0, sizeof(libc_aff), &libc_aff);
  long rrc = syscall(SYS_sched_getaffinity, 0, sizeof(raw_aff), &raw_aff);
  CPU_AND(&intersection, &libc_aff, &online_mask);
  check(lrc == 0 && rrc > 0 && CPU_COUNT(&libc_aff) > 0 &&
        CPU_EQUAL(&intersection, &libc_aff) && CPU_EQUAL(&libc_aff, &raw_aff),
        "affinity_cpu", "allowed subset of online CPUs; libc/raw parity");
  original = libc_aff;
  int selected = -1;
  for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
    if (CPU_ISSET(cpu, &original)) { selected = cpu; break; }
  }
  cpu_set_t one;
  CPU_ZERO(&one);
  if (selected >= 0) CPU_SET(selected, &one);
  int set_ok = selected >= 0 && sched_setaffinity(0, sizeof(one), &one) == 0;
  CPU_ZERO(&libc_aff);
  CPU_ZERO(&raw_aff);
  int pinned_ok = set_ok && sched_getaffinity(0, sizeof(libc_aff), &libc_aff) == 0 &&
                  syscall(SYS_sched_getaffinity, 0, sizeof(raw_aff), &raw_aff) > 0 &&
                  CPU_COUNT(&libc_aff) == 1 && CPU_ISSET(selected, &libc_aff) &&
                  CPU_EQUAL(&libc_aff, &raw_aff);
  check(pinned_ok, "affinity_pin_preserved", "first allowed CPU");
  check(sched_setaffinity(0, sizeof(original), &original) == 0, "affinity_restored", "original mask");
  cpu_set_t stat_before, stat_after, sched_before, sched_after;
  unsigned long long stat_ticks1 = 0, stat_ticks2 = 0, sched_tick1 = 0, sched_tick2 = 0;
  int stat_ok1 = proc_cpu_sample("/proc/stat", &stat_before, &stat_ticks1) == 0;
  int sched_present = access("/proc/schedstat", F_OK) == 0;
  int sched_ok1 = !sched_present || proc_cpu_sample("/proc/schedstat", &sched_before, &sched_tick1) == 0;
  usleep(100000);
  int stat_ok2 = proc_cpu_sample("/proc/stat", &stat_after, &stat_ticks2) == 0;
  int sched_ok2 = !sched_present || proc_cpu_sample("/proc/schedstat", &sched_after, &sched_tick2) == 0;
  check(stat_ok1 && stat_ok2 && CPU_EQUAL(&stat_before, &online_mask) &&
        CPU_EQUAL(&stat_after, &online_mask) && stat_ticks2 > stat_ticks1,
        "cpu_stat_live", "online IDs; accounting advances");
  check(sched_ok1 && sched_ok2 && (!sched_present ||
        (CPU_EQUAL(&sched_before, &online_mask) && CPU_EQUAL(&sched_after, &online_mask) && sched_tick2 > sched_tick1)),
        "cpu_schedstat_live", sched_present ? "online IDs; timestamp advances" : "kernel facility unavailable");

  struct sysinfo libc_info = {0}, raw_info = {0};
  check(sysinfo(&libc_info) == 0 && syscall(SYS_sysinfo, &raw_info) == 0, "sysinfo_interfaces", "libc and syscall");
  long pages = sysconf(_SC_PHYS_PAGES), available = sysconf(_SC_AVPHYS_PAGES);
  long long libc_free = (long long)libc_info.freeram * libc_info.mem_unit;
  long long raw_free = (long long)raw_info.freeram * raw_info.mem_unit;
  long long raw_avphys = (long long)raw_info.freeram * raw_info.mem_unit;
  check(pages * getpagesize() == 12884901888LL && llabs(available * (long long)getpagesize() - raw_avphys) <= 8192,
        "sysconf_pages", "12 GiB total; kernel available pages");
  check((unsigned long long)raw_info.totalram * raw_info.mem_unit == 12884901888ULL &&
        raw_free >= 3113851290LL && raw_free <= 4724464025LL && llabs(raw_free - libc_free) <= 8192 &&
        raw_info.totalswap == 0 && raw_info.procs >= 430 && raw_info.procs <= 540,
        "sysinfo_memory", "virtual memory bounds and libc/syscall agreement");

  FILE *memory = fopen("/proc/meminfo", "r");
  unsigned long long free_kib = 0, available_kib = 0, cached_kib = 0, value;
  char key[64];
  while (memory && fscanf(memory, "%63s %llu kB\n", key, &value) == 2) {
    if (!strcmp(key, "MemFree:")) free_kib = value;
    if (!strcmp(key, "MemAvailable:")) available_kib = value;
    if (!strcmp(key, "Cached:")) cached_kib = value;
  }
  if (memory) fclose(memory);
  check(free_kib && llabs((long long)free_kib * 1024 - raw_free) <= 8192 &&
        available_kib == free_kib + cached_kib,
        "meminfo_memory", "MemFree matches sysinfo within 8 KiB");

  unsigned long p = getauxval(AT_PLATFORM);
  unsigned long hwcap = getauxval(AT_HWCAP);
  unsigned long aux_hwcap = 0;
  int afd = open("/proc/self/auxv", O_RDONLY | O_CLOEXEC);
  if (afd >= 0) {
    unsigned long pair[2];
    while (read(afd, pair, sizeof(pair)) == (ssize_t)sizeof(pair)) {
      if (pair[0] == AT_NULL) break;
      if (pair[0] == AT_HWCAP) aux_hwcap = pair[1];
    }
    close(afd);
  }
  check(p && strcmp((char *)p, "aarch64") == 0 && hwcap != 0 && hwcap == aux_hwcap,
        "getauxval_coherent", p ? (char *)p : "null");

  struct stat st;
  errno = 0;
  int sel_open = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
  int sel_open_err = sel_open < 0 ? errno : 0;
  if (sel_open >= 0) close(sel_open);
  errno = 0;
  int hide_stat = stat("/mnt/vendor/persist_staging", &st);
  int hide_err = hide_stat < 0 ? errno : 0;
  check(stat("/sys/fs/selinux/enforce", &st) == 0 && sel_open < 0 && sel_open_err == EACCES &&
        hide_stat < 0 && hide_err == ENOENT,
        "bpf_lsm_boundary", "selinux EACCES + hidden ENOENT");

  ssize_t xattr_size = getxattr("/proc/self", "security.selinux", NULL, 0);
  char selinux_context[128] = {0};
  ssize_t xattr_read = xattr_size > 0 && xattr_size <= (ssize_t)sizeof(selinux_context)
    ? getxattr("/proc/self", "security.selinux", selinux_context, (size_t)xattr_size) : -1;
  check(xattr_size > 0 && xattr_read == xattr_size && selinux_context[xattr_read - 1] == '\0',
        "selinux_xattr_sizing", xattr_read > 0 ? selinux_context : "");
  return bad ? 1 : 0;
}
C
"$BIN" -O2 -Wall -Wextra -o "$TMP/surfaces" "$TMP/surfaces.c" -ldl
"$ADB_BIN" connect "$ADB_TARGET" >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" push "$TMP/surfaces" "$REMOTE_BIN" >/dev/null
"$ADB_BIN" -s "$ADB_TARGET" shell "chmod 755 '$REMOTE_BIN'" >/dev/null

if [[ -x "$XENOID_BIN" ]]; then
  WRAP="$("$XENOID_BIN" ${INSTANCE_ARG:+--instance "$INSTANCE_ARG"} root exec "$REMOTE_BIN" 2>&1)" || {
    printf '{"ok":false,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$WRAP")"
    exit 1
  }
  OUT="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("stdout","")); sys.exit(0 if d.get("ok") else 1)' "$WRAP")" || {
    printf '{"ok":false,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$WRAP")"
    exit 1
  }
else
  OUT="$("$ADB_BIN" -s "$ADB_TARGET" shell "$REMOTE_BIN" 2>&1)" || {
    printf '{"ok":false,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$OUT")"
    exit 1
  }
fi
if echo "$OUT" | grep -q '=bad'; then
  printf '{"ok":false,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$OUT")"
  exit 1
fi
FILE_OUT="$("$ADB_BIN" -s "$ADB_TARGET" shell 'bad=0; grep -Eiq "redroid|userdebug|test-keys|x86_64" /system/build.prop /vendor/build.prop /system/product/etc/build.prop /system/system_ext/etc/build.prop /vendor/odm/etc/build.prop 2>/dev/null && bad=1; grep -Eiq "AuthenticAMD|EPYC|x86_64|Ubuntu|BOOT_IMAGE|vmlinuz" /proc/cpuinfo /proc/version /proc/cmdline 2>/dev/null && bad=1; grep -Eiq "vda|vdb|virtio|PCI|QEMU|xen|kvm|amd" /proc/diskstats /proc/partitions 2>/dev/null && bad=1; ls /sys/block 2>/dev/null | grep -Eiq "vda|vdb|virtio" && bad=1; cat /sys/class/dmi/id/product_name 2>/dev/null | grep -Eiq "OpenStack|KVM|QEMU" && bad=1; if [ "$bad" = 0 ]; then echo file_sys_surfaces=ok; else echo file_sys_surfaces=bad; exit 1; fi' 2>&1)" || {
  OUT="$OUT
$FILE_OUT"
  printf '{"ok":false,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$OUT")"
  exit 1
}
OUT="$OUT
$FILE_OUT"
printf '{"ok":true,"stdout":%s}\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <<<"$OUT")"
