#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#ifndef MS_NOSYMFOLLOW
#define MS_NOSYMFOLLOW 256
#endif
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#if !defined(__APPLE__)
#include <sys/system_properties.h>
#endif
#include "xenoid_power_supply.h"
#include "../xenoid-input/xenoid_touch_impulse.h"

#ifndef OVERLAY_ROOT
#define OVERLAY_ROOT "/mnt/vendor/persist_staging"
#endif
#define OVERLAY_DIR OVERLAY_ROOT "/overlay.d"
#define OVERLAY_LOCK OVERLAY_ROOT "/.overlay.lock"
#define PROFILE_DIR XENOID_PROFILE_DIR

#define XENOID_KERNEL_RELEASE_DEFAULT "5.10.107-android13-4-00001-g6f2c7c7f0f0e-ab9012097"
static const char *xenoid_kernel_release(void) {
  static char release[96];
#ifdef __APPLE__
  const char *value = getenv("XENOID_TEST_KERNEL_RELEASE");
  if (value && *value && strlen(value) < sizeof(release)) return value;
#else
  int size = __system_property_get("ro.kernel.version", release);
  if (size > 0 && (size_t)size < sizeof(release)) return release;
#endif
  return XENOID_KERNEL_RELEASE_DEFAULT;
}
static int xenoid_refresh_hz(void) {
#ifdef __APPLE__
  const char *value = getenv("XENOID_TEST_DISPLAY_REFRESH_HZ");
#else
  char value[16];
  value[0] = '\0';
  __system_property_get("persist.sys.display.refresh", value);
#endif
#ifdef __APPLE__
  if (value == NULL) return 120;
#endif
  if (!strcmp(value, "60")) return 60;
  if (!strcmp(value, "90")) return 90;
  return 120;
}

static int ensure_dir(const char *p) {
  if (mkdir(p, 0777) == 0) return 0;
  if (errno != EEXIST) return -1;
  struct stat st;
  if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
  errno = ENOTDIR;
  return -1;
}
static int child_path(char *out, size_t n, const char *parent, const char *child) {
  int written = snprintf(out, n, "%s/%s", parent, child);
  if (written < 0 || (size_t)written >= n) {
    errno = ENAMETOOLONG;
    return -1;
  }
  return 0;
}
static int write_text(const char *path, const char *s);
static int write_child_text(const char *parent, const char *child, const char *content) {
  char path[PATH_MAX];
  return child_path(path, sizeof(path), parent, child) || write_text(path, content);
}
static int ensure_symlink_value(const char *target, const char *path) {
  char current[PATH_MAX];
  ssize_t size = readlink(path, current, sizeof(current) - 1);
  if (size >= 0) {
    current[size] = 0;
    if (!strcmp(current, target)) return 0;
  }
  struct stat st;
  if (lstat(path, &st) == 0) {
    if (S_ISDIR(st.st_mode)) {
      errno = EISDIR;
      return -1;
    }
    if (unlink(path)) return -1;
  } else if (errno != ENOENT) {
    return -1;
  }
  return symlink(target, path);
}
static int clear_directory_entries(const char *path) {
  DIR *dir = opendir(path);
  if (!dir) return -1;
  int fail = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    char child[PATH_MAX];
    if (child_path(child, sizeof(child), path, entry->d_name) || unlink(child)) fail = 1;
  }
  closedir(dir);
  return fail ? -1 : 0;
}
static char *read_all(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return strdup("");
  size_t cap = 65536, n = 0; char *b = calloc(1, cap + 1);
  if (!b) { close(fd); return strdup(""); }
  for (;;) {
    if (n + 4096 >= cap) { cap *= 2; char *nb = realloc(b, cap + 1); if (!nb) break; b = nb; }
    ssize_t r = read(fd, b + n, 4096); if (r <= 0) break; n += (size_t)r;
  }
  close(fd); b[n] = 0; return b;
}
static int write_bytes(const char *path, const void *data, size_t n) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return -1;
  ssize_t w = write(fd, data, n); close(fd); chmod(path, 0644); return w == (ssize_t)n ? 0 : -1;
}
static int write_text(const char *path, const char *s) {
  return write_bytes(path, s, strlen(s));
}

/* Stock procfs exposes read-only nodes at 0444, with the per-pid uid/gid map
 * and attr files writable at 0644. Staging files must carry the stock mode
 * or stat() on the bind-mounted node betrays the overlay. */
static int staging_mode_for(const char *target) {
  if (strncmp(target, "/proc/", 6) != 0) return -1;
  if (strncmp(target, "/proc/sys/", 10) == 0) return -1; /* sysctl: 0644 stock */
  if (strstr(target, "/uid_map") || strstr(target, "/gid_map")) return 0644;
  if (strstr(target, "/attr/")) return 0644;
  return 0444;
}
static char *first_or_default(const char *path, const char *fallback) {
  char *s = read_all(path); if (!s || !s[0]) { free(s); return strdup(fallback); }
  size_t n = strcspn(s, "\r\n"); char *o = calloc(1, n + 2); if (!o) { free(s); return strdup(fallback); }
  memcpy(o, s, n); o[n] = '\n'; o[n+1] = 0; free(s); return o;
}



static char *read_mountinfo(void) {
  int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  size_t cap = 32768, n = 0;
  char *b = malloc(cap + 1);
  if (!b) { close(fd); return NULL; }
  for (;;) {
    if (n == cap) {
      if (cap > SIZE_MAX / 2 - 1) { free(b); close(fd); errno = EOVERFLOW; return NULL; }
      cap *= 2;
      char *nb = realloc(b, cap + 1);
      if (!nb) { free(b); close(fd); return NULL; }
      b = nb;
    }
    ssize_t r = read(fd, b + n, cap - n);
    if (r < 0) {
      if (errno == EINTR) continue;
      free(b);
      close(fd);
      return NULL;
    }
    if (r == 0) break;
    n += (size_t)r;
  }
  close(fd);
  b[n] = 0;
  return b;
}

static const char *overlay_targets[] = {
  "/vendor/odm_dlkm/etc/build.prop", "/vendor/vendor_dlkm/etc/build.prop", "/vendor/odm/etc/build.prop",
  "/system/system_dlkm/etc/build.prop", "/system/system_ext/etc/build.prop", "/system/product/etc/build.prop",
  "/vendor/build.prop", "/system/build.prop",
  "/sys/block", "/sys/class/block", "/sys/dev/block",
  "/sys/devices/virtual/block/sda/stat", "/sys/devices/virtual/block/sda/inflight",
  "/sys/devices/virtual/block",
  "/proc/partitions", "/proc/modules", "/proc/iomem", "/proc/ioports", "/proc/kallsyms",
  "/proc/devices", "/proc/misc", "/proc/tty/drivers",
  "/proc/filesystems", "/proc/swaps",
  "/proc/cgroups", "/proc/1/uid_map", "/proc/1/gid_map", "/proc/1/attr/current",
  /* Mount views (/proc/{1,self}/{mounts,mountinfo,mountstats}) and cgroups are
     kernel-owned (xenoid_kmod + private cgroupns), never static bind mounts. */
  "/proc/sys/kernel/ostype", "/proc/sys/kernel/osrelease", "/proc/sys/kernel/version",
  "/proc/sys/kernel/kptr_restrict", "/proc/sys/kernel/dmesg_restrict", "/proc/sys/kernel/perf_event_paranoid",
  "/proc/sys/kernel/modules_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/sys/kernel/yama/ptrace_scope",
  "/proc/cmdline", "/proc/version", "/proc/cpuinfo", "/proc/bus/input/devices", "/proc/fb",
  "/proc/sys/kernel/random/boot_id",
  "/proc/sys/kernel/random/entropy_avail", "/proc/sys/kernel/random/poolsize", "/proc/sys/kernel/random/urandom_min_reseed_secs",
  "/proc/vmstat", "/proc/zoneinfo", "/proc/buddyinfo", "/proc/pagetypeinfo",
  "/sys/class/graphics/fb0/name", "/sys/class/graphics/fb0/virtual_size", "/sys/class/graphics/fb0/bits_per_pixel", "/sys/class/graphics/fb0/modes", "/sys/class/graphics/fb0/refresh_rate",
  "/sys/class/backlight/panel0-backlight/brightness", "/sys/class/backlight/panel0-backlight/max_brightness",
  "/sys/class/backlight/panel0-backlight/actual_brightness", "/sys/class/backlight/panel0-backlight/type",
  "/sys/class/leds/vibrator/brightness", "/sys/class/leds/vibrator/max_brightness",
  "/sys/class/leds/white:flash/brightness", "/sys/class/leds/white:flash/max_brightness",
  "/sys/class/leds/lcd-backlight/brightness", "/sys/class/leds/lcd-backlight/max_brightness",
  "/config/usb_gadget/g1/strings/0x409/serialnumber", "/config/usb_gadget/g1/strings/0x409/manufacturer",
  "/config/usb_gadget/g1/strings/0x409/product", "/config/usb_gadget/g1/idVendor", "/config/usb_gadget/g1/idProduct",
  "/sys/class/android_usb/android0/iSerial", "/sys/class/android_usb/android0/iManufacturer", "/sys/class/android_usb/android0/iProduct",
  "/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor", "/sys/class/dmi/id/board_name",
  "/proc/device-tree/model", "/proc/device-tree/compatible", "/proc/device-tree/name", "/proc/device-tree/serial-number", "/proc/device-tree/chosen/bootargs",
  "/sys/firmware/devicetree/base/model", "/sys/firmware/devicetree/base/compatible", "/sys/firmware/devicetree/base/name",
  "/sys/firmware/devicetree/base/serial-number", "/sys/firmware/devicetree/base/chosen/bootargs",
  "/sys/kernel/debug/tracing/available_filter_functions", "/sys/kernel/debug/tracing/enabled_functions", "/sys/kernel/debug/tracing/kprobe_events",
  "/sys/kernel/debug/tracing/uprobe_events", "/sys/kernel/debug/tracing/trace", "/sys/kernel/tracing/available_filter_functions",
  "/sys/kernel/tracing/enabled_functions", "/sys/kernel/tracing/kprobe_events", "/sys/kernel/tracing/uprobe_events", "/sys/kernel/tracing/trace",
  "/sys/fs/selinux/enforce", "/sys/fs/selinux/policyvers", "/sys/fs/selinux/mls",
  "/sys/fs/selinux/checkreqprot", "/sys/fs/selinux/status",
  "/sys/devices/virtual/dmi/id/product_name", "/sys/devices/virtual/dmi/id/sys_vendor", "/sys/hypervisor/type",
  "/etc/hosts", "/proc/sys/kernel/hostname", "/proc/sys/kernel/domainname", "/proc/sys/kernel/tainted",
  "/sys/class/thermal/thermal_zone0/temp", "/sys/class/thermal/thermal_zone0/type",
  "/sys/class/thermal/thermal_zone1/temp", "/sys/class/thermal/thermal_zone1/type",
  "/sys/class/thermal/thermal_zone2/temp", "/sys/class/thermal/thermal_zone2/type",
  "/sys/class/thermal/thermal_zone3/temp", "/sys/class/thermal/thermal_zone3/type",
  "/sys/class/thermal/thermal_zone4/temp", "/sys/class/thermal/thermal_zone4/type",
  "/sys/class/thermal/thermal_zone5/temp", "/sys/class/thermal/thermal_zone5/type",
  "/sys/class/thermal/thermal_zone6/temp", "/sys/class/thermal/thermal_zone6/type",
  "/sys/class/thermal/thermal_zone7/temp", "/sys/class/thermal/thermal_zone7/type",
  "/sys/class/thermal/thermal_zone8/temp", "/sys/class/thermal/thermal_zone8/type",
  "/sys/class/thermal/thermal_zone9/temp", "/sys/class/thermal/thermal_zone9/type",
  "/sys/class/thermal",
  NULL
};
static const char *deprecated_dynamic_targets[] = {
  "/proc/sys/kernel/random/uuid",
  "/proc/1/cgroup", "/proc/1/status", "/proc/1/mounts", "/proc/1/mountinfo", "/proc/1/mountstats",
  /* Keep kernel-owned CPU and scheduler accounting live. */
  "/proc/diskstats", "/proc/loadavg", "/proc/stat", "/proc/schedstat",
  "/sys/devices/system/cpu",
  "/sys/block/vdb/queue/rotational", "/sys/block/vda/queue/rotational",
  "/sys/block/vdb/size", "/sys/block/vda/size",
  "/proc/driver/rtc", "/sys/class/rtc/rtc0/name", "/sys/class/rtc/rtc0/hctosys",
  "/sys/class/rtc/rtc0/date", "/sys/class/rtc/rtc0/time", "/sys/class/rtc/rtc0/since_epoch",
  "/proc/meminfo", "/proc/interrupts", "/proc/softirqs",
  "/sys/class/power_supply/battery/capacity", "/sys/class/power_supply/battery/status",
  "/sys/class/power_supply/battery/health", "/sys/class/power_supply/battery/present",
  "/sys/class/power_supply/battery/temp", "/sys/class/power_supply/battery/voltage_now",
  "/sys/class/power_supply/battery/technology", "/sys/class/power_supply/battery/capacity_level",
  "/sys/class/power_supply/usb/online", "/sys/class/power_supply/ac/online", "/sys/class/power_supply/wireless/online",
  NULL
};
static const char *preserved_live_targets[] = {
  OVERLAY_DIR "/sda_live_stat",
  OVERLAY_DIR "/sda_live_inflight",
  OVERLAY_DIR "/real_proc_input_devices",
  NULL
};
static int count_in_mountinfo(const char *mi, const char *target) {
  if(!mi || !target) return 0;
  char pat[512]; snprintf(pat,sizeof(pat)," %s ",target);
  int count=0; const char *p=mi;
  while((p=strstr(p,pat))){ count++; p += strlen(pat); }
  return count;
}
static int marker_mounted(const char *target);
static int resolve_overlay_target(const char *target, char *resolved, size_t n) {
  /* /proc/net and /proc/self resolve to /proc/<pid>/...; mounting the pid path
     dies with that process and leaves permanent stale markers. Only resolve
     stable sysfs class symlinks onto /sys/devices/... */
  if (!target || strncmp(target, "/sys/", 5) != 0) return 0;
  if (!realpath(target, resolved)) return 0;
  if (strlen(resolved) >= n) return 0;
  return 1;
}

static int status_json(void) {
  char *mi=read_mountinfo();
  if (!mi) { fprintf(stderr, "mountinfo read failed: %s\n", strerror(errno)); return 1; }
  int expected_count=0, active_count=0, missing=0, duplicates=0;
  for(int i=0; overlay_targets[i]; i++){
    char resolved[PATH_MAX];
    const char *t = resolve_overlay_target(overlay_targets[i], resolved, sizeof(resolved)) ? resolved : overlay_targets[i];
    int c=count_in_mountinfo(mi, t);
    int expected=marker_mounted(t) || (t != overlay_targets[i] && marker_mounted(overlay_targets[i]));
    if(expected){ expected_count++; if(c>0) active_count++; else missing++; }
    if(c>1) duplicates++;
  }
  int ok=expected_count>0 && missing==0 && duplicates==0;
  printf("{\"ok\":%s,\"expectedCount\":%d,\"activeCount\":%d,\"missingCount\":%d,\"duplicateCount\":%d,\"targets\":[",
         ok?"true":"false", expected_count, active_count, missing, duplicates);
  for(int i=0; overlay_targets[i]; i++){
    if(i) printf(",");
    char resolved[PATH_MAX];
    const char *t = resolve_overlay_target(overlay_targets[i], resolved, sizeof(resolved)) ? resolved : overlay_targets[i];
    int c=count_in_mountinfo(mi, t);
    int expected=marker_mounted(t) || (t != overlay_targets[i] && marker_mounted(overlay_targets[i]));
    printf("{\"target\":\"%s\",\"mountCount\":%d,\"overlay\":%s,\"expected\":%s}",
           overlay_targets[i], c, c>0?"true":"false", expected?"true":"false");
  }
  free(mi); printf("]}\n"); return ok?0:1;
}
static void unmark_mounted(const char *target);
static int cleanup_legacy_cpu_detail_mounts(const char *mi) {
  static const char *leaves[] = {
    "regs/identification/midr_el1", "regs/identification/revidr_el1",
    "cpu_capacity",
    "topology/cluster_id", "topology/cluster_cpus", "topology/cluster_cpus_list",
    "topology/core_id", "topology/physical_package_id",
    "topology/thread_siblings_list", "topology/core_siblings", "topology/core_siblings_list",
    "cpufreq/cpuinfo_max_freq", "cpufreq/cpuinfo_min_freq",
    "cpufreq/scaling_cur_freq", "cpufreq/scaling_governor",
    NULL
  };
  int fail = 0;
  for (int cpu = 0; cpu < 8; cpu++) {
    for (int i = 0; leaves[i]; i++) {
      char target[PATH_MAX];
      snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%d/%s", cpu, leaves[i]);
      int count = count_in_mountinfo(mi, target);
      while (count-- > 0) {
        if (umount2(target, MNT_DETACH) && errno != EINVAL) fail++;
      }
      unmark_mounted(target);
    }
  }
  return fail;
}
static int cleanup_target_list(const char *mi, const char *const *targets) {
  int fail = 0;
  for (int i = 0; targets[i]; i++) {
    char resolved[PATH_MAX];
    const char *t = resolve_overlay_target(targets[i], resolved, sizeof(resolved))
        ? resolved : targets[i];
    int count = count_in_mountinfo(mi, t);
    while (count-- > 0) {
      if (umount2(t, MNT_DETACH) && errno != EINVAL) fail++;
    }
    unmark_mounted(t);
  }
  return fail;
}
static int cleanup(void) {
  int fail=0;
  char *mi=read_mountinfo();
  if (!mi) { fprintf(stderr, "mountinfo read failed: %s\n", strerror(errno)); return 1; }
  fail += cleanup_legacy_cpu_detail_mounts(mi);
  fail += cleanup_target_list(mi, overlay_targets);
  fail += cleanup_target_list(mi, deprecated_dynamic_targets);
  fail += cleanup_target_list(mi, preserved_live_targets);
  free(mi); printf("{\"ok\":%s,\"fail\":%d}\n", fail?"false":"true", fail); return fail?1:0;
}

static int target_mounted(const char *target) {
  char *mi = read_mountinfo();
  if (!mi) return -1;
  char pat[512]; snprintf(pat, sizeof(pat), " %s ", target);
  int found = strstr(mi, pat) != NULL;
  free(mi); return found;
}

static void target_marker_path(const char *target, char *out, size_t n) {
  size_t j = 0;
  snprintf(out, n, "%s/.mounted_", OVERLAY_DIR);
  j = strlen(out);
  for (const char *p = target; *p && j + 2 < n; ++p) {
    char c = *p;
    out[j++] = (c == '/' || c == ' ' || c == '\t') ? '_' : c;
  }
  out[j] = 0;
}
static int marker_mounted(const char *target) {
  char m[512]; target_marker_path(target, m, sizeof(m));
  return access(m, F_OK) == 0;
}
static void mark_mounted(const char *target) {
  char m[512]; target_marker_path(target, m, sizeof(m));
  write_text(m, "1\n");
}
static void unmark_mounted(const char *target) {
  char m[512]; target_marker_path(target, m, sizeof(m));
  unlink(m);
}

static int bind_file(const char *fake, const char *target) {
  /* Canonicalize symlinked class paths to device paths; mountinfo records
     the resolved target. */
  char resolved[PATH_MAX];
  const char *t = resolve_overlay_target(target, resolved, sizeof(resolved)) ? resolved : target;
  int mounted = target_mounted(t);
  if (mounted < 0) return -1;
  if (mounted) {
    mark_mounted(t);
    return 0;
  }
  /* Markers persist on /data across container recreate / sysfs node replace.
     Never treat a marker alone as "already mounted". */
  unmark_mounted(t);
  if (t != target) unmark_mounted(target);
  /* /proc/net -> self/net: plain MS_BIND follows the symlink onto a pid-local
     dentry that vanishes with the helper. Prefer NOSYMFOLLOW for /proc paths. */
  unsigned long flags = MS_BIND;
  if (strncmp(t, "/proc/", 6) == 0) flags |= MS_NOSYMFOLLOW;
  if (mount(fake, t, NULL, flags, NULL) != 0) return -1;
  /* Stop shared-peer-group propagation: /data on redroid sits in a shared
     group, and a bind without MS_PRIVATE propagates into thousands of peer
     mounts (observed 4096 stacked copies per target). */
  if (mount(NULL, t, NULL, MS_PRIVATE, NULL) != 0) {
    int saved_errno = errno;
    umount2(t, MNT_DETACH);
    errno = saved_errno;
    return -1;
  }
  mark_mounted(t);
  return 0;
}
static int bind_preserve_live(const char *source, const char *stage) {
  int mounted = target_mounted(stage);
  if (mounted < 0) return -1;
  if (mounted) return 0;
  if (access(source, R_OK) != 0) return 0;
  if (write_text(stage, "") != 0) return -1;
  if (mount(source, stage, NULL, MS_BIND, NULL) != 0) return -1;
  if (mount(NULL, stage, NULL, MS_PRIVATE, NULL) != 0) {
    int saved_errno = errno;
    umount2(stage, MNT_DETACH);
    errno = saved_errno;
    return -1;
  }
  return 0;
}

static int overlay_text(const char *name, const char *target, const char *content) {
  char fake[256]; snprintf(fake, sizeof(fake), "%s/%s", OVERLAY_DIR, name);
  int rc = write_text(fake, content); if (rc) return -1;
  { int m = staging_mode_for(target); if (m >= 0) chmod(fake, (mode_t)m); }
  return bind_file(fake, target);
}
static int overlay_bytes_optional(const char *name, const char *target, const void *content, size_t size) {
  if (access(target, F_OK) != 0) return 0;
  char fake[256]; snprintf(fake, sizeof(fake), "%s/%s", OVERLAY_DIR, name);
  int rc = write_bytes(fake, content, size); if (rc) return -1;
  { int m = staging_mode_for(target); if (m >= 0) chmod(fake, (mode_t)m); }
  return bind_file(fake, target);
}
static int overlay_text_optional(const char *name, const char *target, const char *content) {
  if (access(target, F_OK) != 0) return 0;
  return overlay_text(name, target, content);
}

static int refresh_overlay_text(const char *name, const char *target,
                                const char *text, int mount_target) {
  if (mount_target) return overlay_text_optional(name, target, text);
  /* Existing bind mounts in init/zygote see the same backing inode. Never
   * remount /sys or add any new mount from the periodic rootd invocation. */
  char path[PATH_MAX];
  if (child_path(path, sizeof(path), OVERLAY_DIR, name)) return -1;
  int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return errno == ENOENT ? 0 : -1;
  size_t size = strlen(text);
  int result = write(fd, text, size) == (ssize_t)size && !ftruncate(fd, size) ? 0 : -1;
  close(fd);
  return result;
}
static long read_long_default(const char *path, long fallback) {
  char *s = first_or_default(path, "");
  char *end;
  errno = 0;
  long value = strtol(s, &end, 10);
  int valid = errno == 0 && end != s && (*end == '\n' || *end == '\0');
  free(s);
  return valid ? value : fallback;
}
static void long_line(char *buf, size_t n, long v) { snprintf(buf, n, "%ld\n", v); }




static int overlay_existing_file(const char *name, const char *target) {
  char *content = read_all(target);
  if (!content || !content[0]) {
    free(content);
    errno = ENOENT;
    return -1;
  }
  int result = overlay_text(name, target, content);
  free(content);
  return result;
}
static int overlay_build_props(void) {
  int fail = 0;
  fail += overlay_existing_file("system_build.prop", "/system/build.prop") != 0;
  fail += overlay_existing_file("vendor_build.prop", "/vendor/build.prop") != 0;
  return fail ? -1 : 0;
}
static int overlay_extra_build_props(void) {
  int fail = 0;
  fail += overlay_existing_file("product_build.prop", "/system/product/etc/build.prop") != 0;
  fail += overlay_existing_file("system_ext_build.prop", "/system/system_ext/etc/build.prop") != 0;
  fail += overlay_existing_file("system_dlkm_build.prop", "/system/system_dlkm/etc/build.prop") != 0;
  fail += overlay_existing_file("odm_build.prop", "/vendor/odm/etc/build.prop") != 0;
  fail += overlay_existing_file("vendor_dlkm_build.prop", "/vendor/vendor_dlkm/etc/build.prop") != 0;
  fail += overlay_existing_file("odm_dlkm_build.prop", "/vendor/odm_dlkm/etc/build.prop") != 0;
  return fail ? -1 : 0;
}


static int publish_telemetry_value(const char *path, const char *value,
                                   int wait_for_runtime) {
  size_t size = strlen(value);
  for (int attempt = 0; attempt <= (wait_for_runtime ? 60 : 0); attempt++) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, value, size);
    int saved_errno = n < 0 ? errno : EIO;
    close(fd);
    if (n == (ssize_t)size) return 0;
    if (wait_for_runtime && saved_errno == EPERM && attempt < 60) {
      struct timespec delay = {.tv_sec = 0, .tv_nsec = 50000000L};
      nanosleep(&delay, NULL);
      continue;
    }
    errno = saved_errno;
    return -1;
  }
  errno = EPERM;
  return -1;
}

static int publish_battery(unsigned long long seconds, unsigned int seed,
                           int wait_for_runtime,
                           struct xenoid_battery_sample *sample) {
  char line[256];
  char *technology = first_or_default(
      PROFILE_DIR "/battery_technology", "Li-ion\n");
  if (!technology) return -1;
  technology[strcspn(technology, "\r\n")] = 0;
  struct xenoid_battery_profile profile = {
    .level = read_long_default(PROFILE_DIR "/battery_level", 83),
    .scale = read_long_default(PROFILE_DIR "/battery_scale", 100),
    .voltage_mv = read_long_default(PROFILE_DIR "/battery_voltage", 4100),
    .temperature_deci_c =
        read_long_default(PROFILE_DIR "/battery_temperature", 310),
    .status = read_long_default(PROFILE_DIR "/battery_status", 3),
    .plugged = read_long_default(PROFILE_DIR "/battery_plugged", 0),
    .health = read_long_default(PROFILE_DIR "/battery_health", 2),
    .present = read_long_default(PROFILE_DIR "/battery_present", 1),
    .technology = technology,
    .capacity_mah =
        read_long_default(PROFILE_DIR "/battery_capacityMah", 5003),
    .minimum_capacity_mah =
        read_long_default(PROFILE_DIR "/battery_minimumCapacityMah", 4905),
    .charge_full_design_uah =
        read_long_default(PROFILE_DIR "/battery_chargeFullDesignUah", 5003000),
    .charge_full_uah =
        read_long_default(PROFILE_DIR "/battery_chargeFullUah", 5003000),
  };
  if (profile.level >= 0 && profile.level <= 100 &&
      profile.charge_full_uah > 0 && profile.charge_full_uah <= 100000000)
    profile.charge_counter_uah = (long long)profile.charge_full_uah * profile.level / 100;
  int rc = xenoid_sample_battery(&profile, seconds, seed, sample);
  free(technology);
  if (rc) return rc;
  snprintf(line, sizeof(line), "%d %d %d %d %d %d %d %d %d %d %d\n",
           sample->level, sample->voltage_mv, sample->temperature_deci_c,
           sample->status, sample->plugged, sample->health, sample->present,
           sample->charge_full_design_uah, sample->charge_full_uah,
           sample->charge_counter_uah, sample->current_ua);
  return publish_telemetry_value(XENOID_TELEMETRY_BATTERY_PARAM, line, wait_for_runtime);
}

static const char *thermal_type_default(int i) {
  static const char *types[] = {"skin", "battery", "cpu-0", "cpu-1", "gpu", "modem", "quiet-therm", "usb-therm", "xo-therm", "pa-therm"};
  return (i >= 0 && i < 10) ? types[i] : "skin";
}
static long thermal_temp_default(int i) {
  static const long temps[] = {32000, 31000, 36000, 35500, 34000, 33000, 30000, 30500, 31500, 32500};
  return (i >= 0 && i < 10) ? temps[i] : 32000;
}
static int overlay_thermal_zones(int mount_targets, unsigned long long seconds,
                                 unsigned int seed, long battery_deci_c) {
  int fail = 0;
  const char *thermal = "/sys/class/thermal";
  const char *staged = OVERLAY_DIR "/thermal";
  if (mount_targets && access(thermal, F_OK) != 0) return 0;
  int virtual_zones = access(staged, F_OK) == 0;
  if (mount_targets && !virtual_zones) {
    for (int i = 0; i < 5; i++) {
      char temp[128];
      snprintf(temp, sizeof(temp), "%s/thermal_zone%d/temp", thermal, i);
      virtual_zones |= access(temp, F_OK) != 0;
    }
    if (virtual_zones && (ensure_dir(staged) || chmod(staged, 0755) != 0)) return -1;
  }
  for (int i = 0; i < (virtual_zones ? 5 : 10); i++) {
    char target[128], name[64], profile_key[128], buf[128];
    snprintf(target, sizeof(target), "/sys/class/thermal/thermal_zone%d/temp", i);
    snprintf(name, sizeof(name), "thermal_zone%d_temp", i);
    snprintf(profile_key, sizeof(profile_key), PROFILE_DIR "/thermal_zone%d_temp", i);
    long temp = read_long_default(profile_key, thermal_temp_default(i));
    if (temp > 0 && temp < 1000) temp *= 1000;
    temp = xenoid_sample_thermal(temp, i, battery_deci_c, seconds, seed);
    long_line(buf, sizeof(buf), temp);
    if (virtual_zones) {
      char zone[PATH_MAX];
      snprintf(zone, sizeof(zone), "%s/thermal_zone%d", staged, i);
      if (mount_targets && (ensure_dir(zone) || chmod(zone, 0755) != 0)) return -1;
      char leaf[64];
      snprintf(leaf, sizeof(leaf), "thermal/thermal_zone%d/temp", i);
      if (!mount_targets) {
        fail += refresh_overlay_text(leaf, target, buf, 0) != 0;
        continue;
      }
      fail += write_child_text(zone, "temp", buf) != 0;
      snprintf(profile_key, sizeof(profile_key), PROFILE_DIR "/thermal_zone%d_type", i);
      char *type = first_or_default(profile_key, "");
      if (!type) return -1;
      snprintf(buf, sizeof(buf), "%s\n", thermal_type_default(i));
      fail += write_child_text(zone, "type", type[0] == '\n' || !type[0] ? buf : type) != 0;
      free(type);
      continue;
    }
    fail += refresh_overlay_text(name, target, buf, mount_targets) != 0;
    if (!mount_targets) continue;
    snprintf(target, sizeof(target), "/sys/class/thermal/thermal_zone%d/type", i);
    snprintf(name, sizeof(name), "thermal_zone%d_type", i);
    snprintf(profile_key, sizeof(profile_key), PROFILE_DIR "/thermal_zone%d_type", i);
    char *type = first_or_default(profile_key, "");
    if (!type || !type[0] || type[0] == '\n') {
      free(type);
      snprintf(buf, sizeof(buf), "%s\n", thermal_type_default(i));
      fail += overlay_text_optional(name, target, buf) != 0;
    } else {
      fail += overlay_text_optional(name, target, type) != 0;
      free(type);
    }
  }
  if (mount_targets && virtual_zones && !fail) fail += bind_file(staged, thermal) != 0;
  return fail ? -1 : 0;
}


static int overlay_network_identity_files(void) {
  int fail = 0;
  // Keep only files that exist reliably in redroid; binding over absent /etc/hostname or /etc/resolv.conf is noisy.
  fail += overlay_text("etc_hosts", "/etc/hosts", "127.0.0.1       localhost\n::1             ip6-localhost\n") != 0;
  fail += overlay_text("kernel_hostname", "/proc/sys/kernel/hostname", "localhost\n") != 0;
  fail += overlay_text("kernel_domainname", "/proc/sys/kernel/domainname", "localdomain\n") != 0;
  fail += overlay_text("kernel_tainted", "/proc/sys/kernel/tainted", "0\n") != 0;
  return fail ? -1 : 0;
}
static int overlay_usb_identity(void) {
  int fail = 0;
  char *serial = first_or_default(PROFILE_DIR "/serial", "3A4940E5EDFA\n");
  char *manufacturer = first_or_default(PROFILE_DIR "/usb_manufacturer", "Google\n");
  char *product = first_or_default(PROFILE_DIR "/usb_product", "Pixel 6 Pro\n");
  char *vendor = first_or_default(PROFILE_DIR "/usb_vendor_id", "0x18d1\n");
  char *product_id = first_or_default(PROFILE_DIR "/usb_product_id", "0x4ee7\n");
  fail += overlay_text_optional("usb_gadget_serial", "/config/usb_gadget/g1/strings/0x409/serialnumber", serial) != 0;
  fail += overlay_text_optional("usb_gadget_manufacturer", "/config/usb_gadget/g1/strings/0x409/manufacturer", manufacturer) != 0;
  fail += overlay_text_optional("usb_gadget_product", "/config/usb_gadget/g1/strings/0x409/product", product) != 0;
  fail += overlay_text_optional("usb_gadget_idVendor", "/config/usb_gadget/g1/idVendor", vendor) != 0;
  fail += overlay_text_optional("usb_gadget_idProduct", "/config/usb_gadget/g1/idProduct", product_id) != 0;
  fail += overlay_text_optional("android_usb_iSerial", "/sys/class/android_usb/android0/iSerial", serial) != 0;
  fail += overlay_text_optional("android_usb_iManufacturer", "/sys/class/android_usb/android0/iManufacturer", manufacturer) != 0;
  fail += overlay_text_optional("android_usb_iProduct", "/sys/class/android_usb/android0/iProduct", product) != 0;
  free(serial); free(manufacturer); free(product); free(vendor); free(product_id);
  return fail ? -1 : 0;
}

static void read_profile_token(const char *leaf, const char *fallback, char *out, size_t out_size) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), PROFILE_DIR "/%s", leaf);
  char *value = first_or_default(path, fallback);
  value[strcspn(value, "\r\n")] = 0;
  snprintf(out, out_size, "%s", value[0] ? value : fallback);
  free(value);
}

static int starts_with_ci(const char *s, const char *prefix) {
  for (; *prefix; s++, prefix++) {
    char a = *s;
    char b = *prefix;
    if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
    if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
    if (a != b) return 0;
  }
  return 1;
}

static int is_qcom_platform(const char *platform) {
  return starts_with_ci(platform, "sm") ||
         starts_with_ci(platform, "qcm") ||
         starts_with_ci(platform, "sdm") ||
         starts_with_ci(platform, "lahaina") ||
         starts_with_ci(platform, "taro") ||
         starts_with_ci(platform, "kalama") ||
         starts_with_ci(platform, "parrot") ||
         starts_with_ci(platform, "holi") ||
         starts_with_ci(platform, "blair");
}

static int overlay_kernel_device_tables(void) {
  int fail = 0;
  char tty[32];
  read_profile_token("kernel_tty", "ttySAC0", tty, sizeof(tty));
  const char *tty_drivers = !strncmp(tty, "ttyMSM", 6)
    ? "/dev/tty             /dev/tty        5       0 system:/dev/tty\n"
      "/dev/console         /dev/console    5       1 system:console\n"
      "msm_serial_hs        /dev/ttyMSM     240 0-3 serial\n"
      "pty_slave            /dev/pts      136 0-1048575 pty:slave\n"
      "pty_master           /dev/ptm      128 0-1048575 pty:master\n"
    : "/dev/tty             /dev/tty        5       0 system:/dev/tty\n"
      "/dev/console         /dev/console    5       1 system:console\n"
      "exynos4210-uart      /dev/ttySAC     204 64-67 serial\n"
      "pty_slave            /dev/pts      136 0-1048575 pty:slave\n"
      "pty_master           /dev/ptm      128 0-1048575 pty:master\n";
  fail += overlay_text_optional("proc_devices", "/proc/devices",
    "Character devices:\n"
    "  1 mem\n"
    "  5 /dev/tty\n"
    " 10 misc\n"
    " 13 input\n"
    " 29 fb\n"
    " 81 video4linux\n"
    "254 binder\n\n"
    "Block devices:\n"
    "  7 loop\n"
    "179 mmc\n"
    "253 device-mapper\n") != 0;
  fail += overlay_text_optional("proc_misc", "/proc/misc",
    "200 tun\n"
    " 57 binder\n"
    " 56 hwbinder\n"
    " 55 vndbinder\n"
    " 54 ashmem\n"
    " 53 uinput\n") != 0;
  fail += overlay_text_optional("proc_tty_drivers", "/proc/tty/drivers", tty_drivers) != 0;
  return fail ? -1 : 0;
}


static int overlay_kallsyms_tracing(void) {
  int fail = 0;
  const char *kallsyms =
    "0000000000000000 T _text\n"
    "0000000000000000 T start_kernel\n"
    "0000000000000000 T rest_init\n"
    "0000000000000000 T cpu_startup_entry\n";
  const char *available =
    "start_kernel\n"
    "rest_init\n"
    "cpu_startup_entry\n"
    "schedule\n"
    "do_sys_openat2\n";
  fail += overlay_text_optional("proc_kallsyms", "/proc/kallsyms", kallsyms) != 0;
  fail += overlay_text_optional("debug_tracing_available_filter_functions", "/sys/kernel/debug/tracing/available_filter_functions", available) != 0;
  fail += overlay_text_optional("debug_tracing_enabled_functions", "/sys/kernel/debug/tracing/enabled_functions", "") != 0;
  fail += overlay_text_optional("debug_tracing_kprobe_events", "/sys/kernel/debug/tracing/kprobe_events", "") != 0;
  fail += overlay_text_optional("debug_tracing_uprobe_events", "/sys/kernel/debug/tracing/uprobe_events", "") != 0;
  fail += overlay_text_optional("debug_tracing_trace", "/sys/kernel/debug/tracing/trace", "# tracer: nop\n#\n") != 0;
  fail += overlay_text_optional("tracing_available_filter_functions", "/sys/kernel/tracing/available_filter_functions", available) != 0;
  fail += overlay_text_optional("tracing_enabled_functions", "/sys/kernel/tracing/enabled_functions", "") != 0;
  fail += overlay_text_optional("tracing_kprobe_events", "/sys/kernel/tracing/kprobe_events", "") != 0;
  fail += overlay_text_optional("tracing_uprobe_events", "/sys/kernel/tracing/uprobe_events", "") != 0;
  fail += overlay_text_optional("tracing_trace", "/sys/kernel/tracing/trace", "# tracer: nop\n#\n") != 0;
  return fail ? -1 : 0;
}

static int overlay_kernel_virtualization_texts(void) {
  int fail = 0;
  char tty[32], platform[64];
  read_profile_token("kernel_tty", "ttySAC0", tty, sizeof(tty));
  read_profile_token("device_platform", "gs101", platform, sizeof(platform));
  const char *iomem = (!strncmp(tty, "ttyMSM", 6) || is_qcom_platform(platform))
    ? XENOID_QCOM_SM_IOMEM
    : XENOID_GS101_IOMEM;
  fail += overlay_text_optional("proc_modules", "/proc/modules", "");
  fail += overlay_text_optional("proc_iomem", "/proc/iomem", iomem);
  fail += overlay_text_optional("proc_ioports", "/proc/ioports", "");
  return fail ? -1 : 0;
}

static int overlay_devicetree_identity(void) {
  int fail = 0;
  char *serial = first_or_default(PROFILE_DIR "/serial", "3A4940E5EDFA\n");
  char manufacturer[64], model_raw[96], hw[64], platform[64], sku[64], tty[32];
  read_profile_token("device_manufacturer", "Google", manufacturer, sizeof(manufacturer));
  read_profile_token("device_model", "Pixel 6 Pro", model_raw, sizeof(model_raw));
  read_profile_token("device_hardware", "raven", hw, sizeof(hw));
  read_profile_token("device_platform", "gs101", platform, sizeof(platform));
  read_profile_token("device_sku", "G8V0U", sku, sizeof(sku));
  read_profile_token("kernel_tty", "ttySAC0", tty, sizeof(tty));

  char model[160], name[80], bootargs[512], compatible[192];
  snprintf(model, sizeof(model), "%s %s\n", manufacturer, model_raw);
  snprintf(name, sizeof(name), "%s\n", hw);
  snprintf(bootargs, sizeof(bootargs),
           "console=%s androidboot.hardware=%s androidboot.hardware.sku=%s "
           "androidboot.verifiedbootstate=green androidboot.veritymode=enforcing\n",
           tty, hw, sku);
  char brand_lower[64];
  size_t bl = 0;
  for (; manufacturer[bl] && bl + 1 < sizeof(brand_lower); bl++) {
    char c = manufacturer[bl];
    brand_lower[bl] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
  }
  brand_lower[bl] = '\0';
  int c1 = snprintf(compatible, sizeof(compatible), "%s,%s", brand_lower, hw);
  size_t clen = 0;
  if (c1 > 0 && (size_t)(c1 + 2) < sizeof(compatible)) {
    clen = (size_t)c1 + 1;
    int c2 = snprintf(compatible + clen, sizeof(compatible) - clen, "%s,%s", brand_lower, platform);
    if (c2 > 0 && clen + (size_t)c2 + 1 <= sizeof(compatible)) clen += (size_t)c2 + 1;
  }
  if (clen == 0) {
    static const char fallback_compat[] = "google,raven\0google,gs101\0";
    memcpy(compatible, fallback_compat, sizeof(fallback_compat) - 1);
    clen = sizeof(fallback_compat) - 1;
  }

  fail += overlay_text_optional("proc_dt_model", "/proc/device-tree/model", model) != 0;
  fail += overlay_bytes_optional("proc_dt_compatible", "/proc/device-tree/compatible", compatible, clen) != 0;
  fail += overlay_text_optional("proc_dt_name", "/proc/device-tree/name", name) != 0;
  fail += overlay_text_optional("proc_dt_serial", "/proc/device-tree/serial-number", serial) != 0;
  fail += overlay_text_optional("proc_dt_bootargs", "/proc/device-tree/chosen/bootargs", bootargs) != 0;
  fail += overlay_text_optional("fw_dt_model", "/sys/firmware/devicetree/base/model", model) != 0;
  fail += overlay_bytes_optional("fw_dt_compatible", "/sys/firmware/devicetree/base/compatible", compatible, clen) != 0;
  fail += overlay_text_optional("fw_dt_name", "/sys/firmware/devicetree/base/name", name) != 0;
  fail += overlay_text_optional("fw_dt_serial", "/sys/firmware/devicetree/base/serial-number", serial) != 0;
  fail += overlay_text_optional("fw_dt_bootargs", "/sys/firmware/devicetree/base/chosen/bootargs", bootargs) != 0;
  free(serial);
  return fail ? -1 : 0;
}

static int overlay_dmi_hypervisor(void) {
  int fail = 0;
  char manufacturer[64], model_raw[96], hw[64];
  read_profile_token("device_manufacturer", "Google", manufacturer, sizeof(manufacturer));
  read_profile_token("device_model", "Pixel 6 Pro", model_raw, sizeof(model_raw));
  read_profile_token("device_hardware", "raven", hw, sizeof(hw));
  char full_model[160], vendor_line[80], board_line[80];
  snprintf(full_model, sizeof(full_model), "%s %s\n", manufacturer, model_raw);
  snprintf(vendor_line, sizeof(vendor_line), "%s\n", manufacturer);
  snprintf(board_line, sizeof(board_line), "%s\n", hw);
  fail += overlay_text_optional("dmi_product_name", "/sys/class/dmi/id/product_name", full_model) != 0;
  fail += overlay_text_optional("dmi_sys_vendor", "/sys/class/dmi/id/sys_vendor", vendor_line) != 0;
  fail += overlay_text_optional("dmi_board_vendor", "/sys/class/dmi/id/board_vendor", vendor_line) != 0;
  fail += overlay_text_optional("dmi_board_name", "/sys/class/dmi/id/board_name", board_line) != 0;
  fail += overlay_text_optional("virtual_dmi_product_name", "/sys/devices/virtual/dmi/id/product_name", full_model) != 0;
  fail += overlay_text_optional("virtual_dmi_sys_vendor", "/sys/devices/virtual/dmi/id/sys_vendor", vendor_line) != 0;
  fail += overlay_text_optional("hypervisor_type", "/sys/hypervisor/type", "\n") != 0;
  return fail ? -1 : 0;
}

struct storage_profile_view {
  unsigned long long capacity_bytes;
  unsigned long long sector_size_bytes;
  unsigned long long sector_count;
  unsigned int dev_major;
  unsigned int dev_minor;
  char block_device[32];
  char mount_source[128];
  char filesystem[16];
};

static int load_storage_profile(struct storage_profile_view *view) {
  long capacity = read_long_default(
      PROFILE_DIR "/storage_capacityBytes", 128000000000L);
  long sector_size = read_long_default(
      PROFILE_DIR "/storage_sectorSizeBytes", 512);
  long sector_count = read_long_default(
      PROFILE_DIR "/storage_sectorCount", 250000000);
  char *block_device = first_or_default(
      PROFILE_DIR "/storage_blockDevice", "sda\n");
  block_device[strcspn(block_device, "\r\n")] = 0;
  const char *mount_source_leaf =
      access(PROFILE_DIR "/storage_mountSource", R_OK) == 0
          ? PROFILE_DIR "/storage_mountSource"
          : PROFILE_DIR "/storage_mount_source";
  char *mount_source = first_or_default(
      mount_source_leaf,
      "/dev/block/platform/14700000.ufs/by-name/userdata\n");
  mount_source[strcspn(mount_source, "\r\n")] = 0;
  char *filesystem = first_or_default(
      PROFILE_DIR "/storage_filesystem", "f2fs\n");
  filesystem[strcspn(filesystem, "\r\n")] = 0;
  char block_path[PATH_MAX];
  struct stat block_stat;
  int path_written = snprintf(
      block_path, sizeof(block_path), "/dev/block/%s", block_device);
  int capacity_ok = (capacity == 128000000000L || capacity == 256000000000L || capacity == 512000000000L);
  int mount_source_ok = !strncmp(mount_source, "/dev/block/platform/", 20)
      && strstr(mount_source, "/by-name/userdata") != NULL
      && strstr(mount_source, "..") == NULL;
  int valid = capacity > 0 && sector_size > 0 && sector_count > 0
      && (unsigned long long)sector_count
          <= ~0ULL / (unsigned long long)sector_size
      && (unsigned long long)capacity
          == (unsigned long long)sector_size * (unsigned long long)sector_count
      && capacity_ok
      && sector_size == 512
      && !strcmp(block_device, "sda")
      && mount_source_ok
      && !strcmp(filesystem, "f2fs")
      && path_written > 0 && (size_t)path_written < sizeof(block_path)
      && stat(block_path, &block_stat) == 0 && S_ISBLK(block_stat.st_mode);
  if (valid) {
    view->capacity_bytes = (unsigned long long)capacity;
    view->sector_size_bytes = (unsigned long long)sector_size;
    view->sector_count = (unsigned long long)sector_count;
    view->dev_major = major(block_stat.st_rdev);
    view->dev_minor = minor(block_stat.st_rdev);
    snprintf(view->block_device, sizeof(view->block_device), "%s", block_device);
    snprintf(view->mount_source, sizeof(view->mount_source), "%s", mount_source);
    snprintf(view->filesystem, sizeof(view->filesystem), "%s", filesystem);
  }
  free(block_device);
  free(mount_source);
  free(filesystem);
  return valid ? 0 : -1;
}

static int overlay_storage_proc(void) {
  struct storage_profile_view view;
  char parts[512], dev_spec[64];
  if (load_storage_profile(&view)) return -1;
  int parts_written = snprintf(
      parts, sizeof(parts),
      "major minor  #blocks  name\n\n"
      "%4u %8u %10llu %s\n",
      view.dev_major, view.dev_minor,
      view.capacity_bytes / 1024ULL, view.block_device);
  int dev_written = snprintf(
      dev_spec, sizeof(dev_spec), "%u:%u\n", view.dev_major, view.dev_minor);
  if (parts_written < 0 || (size_t)parts_written >= sizeof(parts)
      || dev_written < 0 || (size_t)dev_written >= sizeof(dev_spec)) return -1;
  int fail = 0;
  /* Register this runtime's backing /data block device with xenoid_kmod so
     /proc/diskstats serves live kernel I/O counters as sda without any
     static bind mount. */
  fail += publish_telemetry_value(
      "/sys/module/xenoid_kmod/parameters/data_block_dev", dev_spec, 1) != 0;
  fail += overlay_text("partitions", "/proc/partitions", parts) != 0;
  return fail ? -1 : 0;
}

static int overlay_block_sysfs(void) {
  struct storage_profile_view view;
  char stage[PATH_MAX], devices[PATH_MAX], virtual_devices[PATH_MAX];
  char device_root[PATH_MAX], block_root[PATH_MAX], class_root[PATH_MAX];
  char class_block[PATH_MAX], dev_root[PATH_MAX], dev_block[PATH_MAX];
  char sda_root[PATH_MAX], queue_root[PATH_MAX], link_path[PATH_MAX];
  char size[64], sector_size[64], dev_number[64], uevent[256];
  if (load_storage_profile(&view)) return -1;
  if (child_path(stage, sizeof(stage), OVERLAY_DIR, "storage_sysfs")
      || child_path(devices, sizeof(devices), stage, "devices")
      || child_path(virtual_devices, sizeof(virtual_devices), devices, "virtual")
      || child_path(device_root, sizeof(device_root), virtual_devices, "block")
      || child_path(sda_root, sizeof(sda_root), device_root, view.block_device)
      || child_path(queue_root, sizeof(queue_root), sda_root, "queue")
      || child_path(block_root, sizeof(block_root), stage, "block")
      || child_path(class_root, sizeof(class_root), stage, "class")
      || child_path(class_block, sizeof(class_block), class_root, "block")
      || child_path(dev_root, sizeof(dev_root), stage, "dev")
      || child_path(dev_block, sizeof(dev_block), dev_root, "block")) return -1;
  if (ensure_dir(stage) || ensure_dir(devices) || ensure_dir(virtual_devices)
      || ensure_dir(device_root) || ensure_dir(sda_root) || ensure_dir(queue_root)
      || ensure_dir(block_root) || ensure_dir(class_root) || ensure_dir(class_block)
      || ensure_dir(dev_root) || ensure_dir(dev_block)) return -1;
  if (chmod(device_root, 0755) || chmod(sda_root, 0755)
      || chmod(queue_root, 0755) || chmod(block_root, 0755)
      || chmod(class_block, 0755) || chmod(dev_block, 0755)) return -1;
  int size_written = snprintf(size, sizeof(size), "%llu\n", view.sector_count);
  int sector_written = snprintf(
      sector_size, sizeof(sector_size), "%llu\n", view.sector_size_bytes);
  int dev_written = snprintf(
      dev_number, sizeof(dev_number), "%u:%u\n", view.dev_major, view.dev_minor);
  int uevent_written = snprintf(
      uevent, sizeof(uevent),
      "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=disk\n",
      view.dev_major, view.dev_minor, view.block_device);
  if (size_written < 0 || (size_t)size_written >= sizeof(size)
      || sector_written < 0 || (size_t)sector_written >= sizeof(sector_size)
      || dev_written < 0 || (size_t)dev_written >= sizeof(dev_number)
      || uevent_written < 0 || (size_t)uevent_written >= sizeof(uevent)) return -1;
  char live_stat_stage[PATH_MAX], live_inflight_stage[PATH_MAX];
  if (child_path(live_stat_stage, sizeof(live_stat_stage), OVERLAY_DIR, "sda_live_stat")
      || child_path(live_inflight_stage, sizeof(live_inflight_stage), OVERLAY_DIR, "sda_live_inflight"))
    return -1;
  int fail = 0;
  {
    char real_stat[PATH_MAX], real_inflight[PATH_MAX];
    snprintf(real_stat, sizeof(real_stat),
             "/sys/dev/block/%u:%u/stat", view.dev_major, view.dev_minor);
    snprintf(real_inflight, sizeof(real_inflight),
             "/sys/dev/block/%u:%u/inflight", view.dev_major, view.dev_minor);
    if (bind_preserve_live(real_stat, live_stat_stage) != 0) fail++;
    if (bind_preserve_live(real_inflight, live_inflight_stage) != 0) fail++;
  }
  fail += write_child_text(sda_root, "size", size) != 0;
  fail += write_child_text(sda_root, "dev", dev_number) != 0;
  fail += write_child_text(sda_root, "removable", "0\n") != 0;
  fail += write_child_text(sda_root, "ro", "0\n") != 0;
  fail += write_child_text(sda_root, "range", "16\n") != 0;
  fail += write_child_text(sda_root, "capability", "50\n") != 0;
  fail += write_child_text(sda_root, "uevent", uevent) != 0;
  fail += write_child_text(queue_root, "rotational", "0\n") != 0;
  fail += write_child_text(queue_root, "logical_block_size", sector_size) != 0;
  fail += write_child_text(queue_root, "physical_block_size", sector_size) != 0;
  fail += write_child_text(queue_root, "minimum_io_size", sector_size) != 0;
  fail += write_child_text(queue_root, "optimal_io_size", "0\n") != 0;
  fail += write_child_text(queue_root, "read_ahead_kb", "128\n") != 0;
  fail += write_child_text(queue_root, "nr_requests", "128\n") != 0;
  fail += write_child_text(queue_root, "scheduler", "[none] mq-deadline\n") != 0;
  if (fail) return -1;
  if (child_path(link_path, sizeof(link_path), block_root, view.block_device)
      || ensure_symlink_value("../devices/virtual/block/sda", link_path)
      || child_path(link_path, sizeof(link_path), class_block, view.block_device)
      || ensure_symlink_value("../../devices/virtual/block/sda", link_path)
      || clear_directory_entries(dev_block)) return -1;
  char dev_link_name[64];
  int link_written = snprintf(
      dev_link_name, sizeof(dev_link_name), "%u:%u", view.dev_major, view.dev_minor);
  if (link_written < 0 || (size_t)link_written >= sizeof(dev_link_name)
      || child_path(link_path, sizeof(link_path), dev_block, dev_link_name)
      || ensure_symlink_value("../../devices/virtual/block/sda", link_path)) return -1;

  /* File binds need mountpoints in the projected directory, not the old sysfs tree. */
  int have_stat = target_mounted(live_stat_stage);
  int have_inflight = target_mounted(live_inflight_stage);
  if (have_stat < 0 || have_inflight < 0
      || (have_stat && write_child_text(sda_root, "stat", ""))
      || (have_inflight && write_child_text(sda_root, "inflight", ""))) return -1;

  fail += bind_file(device_root, "/sys/devices/virtual/block") != 0;
  fail += bind_file(block_root, "/sys/block") != 0;
  fail += bind_file(class_block, "/sys/class/block") != 0;
  fail += bind_file(dev_block, "/sys/dev/block") != 0;
  if (have_stat) {
    fail += bind_file(live_stat_stage, "/sys/devices/virtual/block/sda/stat") != 0;
  }
  if (have_inflight) {
    fail += bind_file(live_inflight_stage, "/sys/devices/virtual/block/sda/inflight") != 0;
  }
  return fail ? -1 : 0;
}

struct memory_profile_view {
  unsigned long long total_kib;
  unsigned long long free_kib;
  unsigned long long cached_kib;
  unsigned long long active_anon_kib;
  unsigned long long inactive_anon_kib;
  unsigned long long active_file_kib;
  unsigned long long inactive_file_kib;
  unsigned long long anon_kib;
  unsigned long long mapped_kib;
  unsigned long long shmem_kib;
  unsigned long long slab_reclaimable_kib;
  unsigned long long slab_unreclaimable_kib;
  unsigned long long kernel_stack_kib;
  unsigned long long page_tables_kib;
};

static int load_memory_profile(struct memory_profile_view *view) {
  memset(view, 0, sizeof(*view));
  FILE *source = fopen("/proc/meminfo", "re");
  if (!source) return -1;
  char line[128], key[32];
  unsigned long long value;
  while (fgets(line, sizeof(line), source)) {
    if (sscanf(line, "%31s %llu", key, &value) != 2) continue;
#define SAMPLE(field, label) if (!strcmp(key, label)) view->field = value; else
    SAMPLE(total_kib, "MemTotal:")
    SAMPLE(free_kib, "MemFree:")
    SAMPLE(cached_kib, "Cached:")
    SAMPLE(active_anon_kib, "Active(anon):")
    SAMPLE(inactive_anon_kib, "Inactive(anon):")
    SAMPLE(active_file_kib, "Active(file):")
    SAMPLE(inactive_file_kib, "Inactive(file):")
    SAMPLE(anon_kib, "AnonPages:")
    SAMPLE(mapped_kib, "Mapped:")
    SAMPLE(shmem_kib, "Shmem:")
    SAMPLE(slab_reclaimable_kib, "SReclaimable:")
    SAMPLE(slab_unreclaimable_kib, "SUnreclaim:")
    SAMPLE(kernel_stack_kib, "KernelStack:")
    SAMPLE(page_tables_kib, "PageTables:")
    (void)0;
#undef SAMPLE
  }
  fclose(source);
  if (!view->total_kib || view->free_kib > view->total_kib) {
    errno = EINVAL;
    return -1;
  }
  return 0;
}

static int append_unsigned_column(
    char *buffer, size_t capacity, size_t *used, unsigned long long value) {
  int written = snprintf(buffer + *used, capacity - *used, " %10llu", value);
  if (written < 0 || (size_t)written >= capacity - *used) return -1;
  *used += (size_t)written;
  return 0;
}

static int overlay_memory_proc_details(int mount_targets) {
  struct memory_profile_view view;
  char vmstat[2048], zoneinfo[1024], buddyinfo[1024], pagetypeinfo[4096];
  unsigned long long buddy[11] = {0};
  if (load_memory_profile(&view)) return -1;
  const unsigned long long page_kib = 4ULL;
  unsigned long long total_pages = view.total_kib / page_kib;
  unsigned long long free_pages = view.free_kib / page_kib;
  unsigned long long managed_pages = total_pages - total_pages / 48ULL;
  unsigned long long target_small_pages = free_pages / 64ULL;
  unsigned long long remaining_pages = free_pages;
  for (int order = 0; order < 10; order++) {
    buddy[order] = target_small_pages >> order;
    remaining_pages -= buddy[order] << order;
  }
  for (int order = 10; order >= 0; order--) {
    unsigned long long count = remaining_pages >> order;
    buddy[order] += count;
    remaining_pages -= count << order;
  }
  if (remaining_pages != 0) return -1;

  int written = snprintf(
      vmstat, sizeof(vmstat),
      "nr_free_pages %llu\n"
      "nr_zone_inactive_anon %llu\n"
      "nr_zone_active_anon %llu\n"
      "nr_zone_inactive_file %llu\n"
      "nr_zone_active_file %llu\n"
      "nr_zone_unevictable 0\n"
      "nr_mlock 0\n"
      "nr_anon_pages %llu\n"
      "nr_mapped %llu\n"
      "nr_file_pages %llu\n"
      "nr_shmem %llu\n"
      "nr_dirty 32\n"
      "nr_writeback 0\n"
      "nr_slab_reclaimable %llu\n"
      "nr_slab_unreclaimable %llu\n"
      "nr_kernel_stack %llu\n"
      "nr_page_table_pages %llu\n"
      "pgpgin 120000\n"
      "pgpgout 220000\n"
      "pswpin 0\n"
      "pswpout 0\n"
      "pgfault 500000\n"
      "pgmajfault 120\n",
      free_pages, view.inactive_anon_kib / page_kib,
      view.active_anon_kib / page_kib, view.inactive_file_kib / page_kib,
      view.active_file_kib / page_kib, view.anon_kib / page_kib,
      view.mapped_kib / page_kib, view.cached_kib / page_kib,
      view.shmem_kib / page_kib, view.slab_reclaimable_kib / page_kib,
      view.slab_unreclaimable_kib / page_kib,
      view.kernel_stack_kib / page_kib, view.page_tables_kib / page_kib);
  if (written < 0 || (size_t)written >= sizeof(vmstat)) return -1;

  written = snprintf(
      zoneinfo, sizeof(zoneinfo),
      "Node 0, zone   Normal\n"
      "  pages free     %llu\n"
      "        min      %llu\n"
      "        low      %llu\n"
      "        high     %llu\n"
      "        spanned  %llu\n"
      "        present  %llu\n"
      "        managed  %llu\n"
      "  start_pfn:     0\n",
      free_pages, total_pages / 384ULL, total_pages / 192ULL,
      total_pages / 128ULL, total_pages, total_pages, managed_pages);
  if (written < 0 || (size_t)written >= sizeof(zoneinfo)) return -1;

  size_t used = 0;
  written = snprintf(buddyinfo, sizeof(buddyinfo), "Node 0, zone   Normal");
  if (written < 0 || (size_t)written >= sizeof(buddyinfo)) return -1;
  used = (size_t)written;
  for (int order = 0; order <= 10; order++) {
    if (append_unsigned_column(buddyinfo, sizeof(buddyinfo), &used, buddy[order])) return -1;
  }
  if (used + 2 > sizeof(buddyinfo)) return -1;
  buddyinfo[used++] = '\n';
  buddyinfo[used] = 0;

  written = snprintf(
      pagetypeinfo, sizeof(pagetypeinfo),
      "Page block order: 9\n"
      "Pages per block:  512\n\n"
      "Free pages count per migrate type at order");
  if (written < 0 || (size_t)written >= sizeof(pagetypeinfo)) return -1;
  used = (size_t)written;
  for (int order = 0; order <= 10; order++) {
    if (append_unsigned_column(pagetypeinfo, sizeof(pagetypeinfo), &used, order)) return -1;
  }
  if (used + 2 > sizeof(pagetypeinfo)) return -1;
  pagetypeinfo[used++] = '\n';
  pagetypeinfo[used] = 0;
  static const char *migrate_types[3] = {"Unmovable  ", "Movable    ", "Reclaimable"};
  for (int type = 0; type < 3; type++) {
    written = snprintf(
        pagetypeinfo + used, sizeof(pagetypeinfo) - used,
        "Node    0, zone   Normal, type %s",
        migrate_types[type]);
    if (written < 0 || (size_t)written >= sizeof(pagetypeinfo) - used) return -1;
    used += (size_t)written;
    for (int order = 0; order <= 10; order++) {
      unsigned long long quarter = buddy[order] / 4ULL;
      unsigned long long count = type == 1 ? buddy[order] - 2ULL * quarter : quarter;
      if (append_unsigned_column(
              pagetypeinfo, sizeof(pagetypeinfo), &used, count)) return -1;
    }
    if (used + 2 > sizeof(pagetypeinfo)) return -1;
    pagetypeinfo[used++] = '\n';
    pagetypeinfo[used] = 0;
  }

  int fail = 0;
  fail += refresh_overlay_text("proc_vmstat", "/proc/vmstat", vmstat, mount_targets) != 0;
  fail += refresh_overlay_text("proc_zoneinfo", "/proc/zoneinfo", zoneinfo, mount_targets) != 0;
  fail += refresh_overlay_text("proc_buddyinfo", "/proc/buddyinfo", buddyinfo, mount_targets) != 0;
  fail += refresh_overlay_text("proc_pagetypeinfo", "/proc/pagetypeinfo", pagetypeinfo, mount_targets) != 0;
  return fail ? -1 : 0;
}

static int overlay_kernel_proc_misc(void) {
  int fail = 0;
  fail += overlay_text_optional("proc_swaps", "/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n") != 0;
  fail += overlay_text_optional("proc_filesystems", "/proc/filesystems",
    "nodev\tsysfs\n"
    "nodev\ttmpfs\n"
    "nodev\tproc\n"
    "nodev\tdevpts\n"
    "\text4\n"
    "\tf2fs\n"
    "nodev\tselinuxfs\n"
    "nodev\tbinder\n") != 0;
  fail += overlay_text_optional("kernel_ostype", "/proc/sys/kernel/ostype", "Linux\n") != 0;
  char release[100], date_str[64], kver[128];
  snprintf(release, sizeof(release), "%s\n", xenoid_kernel_release());
  read_profile_token("kernel_version_date", "Wed Oct 5 04:00:00 UTC 2022", date_str, sizeof(date_str));
  snprintf(kver, sizeof(kver), "#1 SMP PREEMPT %s\n", date_str);
  fail += overlay_text_optional("kernel_osrelease", "/proc/sys/kernel/osrelease", release) != 0;
  fail += overlay_text_optional("kernel_version", "/proc/sys/kernel/version", kver) != 0;
  return fail ? -1 : 0;
}

static int overlay_kernel_hardening_sysctls(void) {
  int fail = 0;
  fail += overlay_text_optional("kernel_kptr_restrict", "/proc/sys/kernel/kptr_restrict", "2\n") != 0;
  fail += overlay_text_optional("kernel_dmesg_restrict", "/proc/sys/kernel/dmesg_restrict", "1\n") != 0;
  fail += overlay_text_optional("kernel_perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid", "3\n") != 0;
  fail += overlay_text_optional("kernel_modules_disabled", "/proc/sys/kernel/modules_disabled", "1\n") != 0;
  fail += overlay_text_optional("kernel_unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", "1\n") != 0;
  fail += overlay_text_optional("kernel_yama_ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", "2\n") != 0;
  return fail ? -1 : 0;
}

static int overlay_proc_identity_tables(void) {
  int fail = 0;
  const char *uidmap = "         0          0 4294967295\n";
  const char *ctx = "u:r:init:s0\n";
  fail += overlay_text_optional("proc_1_uid_map", "/proc/1/uid_map", uidmap) != 0;
  fail += overlay_text_optional("proc_1_gid_map", "/proc/1/gid_map", uidmap) != 0;
  fail += overlay_text_optional("proc_1_attr_current", "/proc/1/attr/current", ctx) != 0;
  return fail ? -1 : 0;
}

#define XENOID_MAX_CPUS 9u
#define XENOID_DEFAULT_ARMV82_FEATURES \
  "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp"

struct cpu_profile_view {
  unsigned int count;
  char implementer[16];
  char hardware[64];
  char allowed_features[768];
  char part[XENOID_MAX_CPUS][16];
  char model[XENOID_MAX_CPUS][65];
  unsigned int variant[XENOID_MAX_CPUS];
  unsigned int revision[XENOID_MAX_CPUS];
  unsigned int capacity[XENOID_MAX_CPUS];
  unsigned int cluster[XENOID_MAX_CPUS];
};

static void profile_line_value(const char *leaf, const char *fallback, char *out, size_t out_size) {
  read_profile_token(leaf, fallback, out, out_size);
}

static void default_core_geometry(const char *part, int cpu,
                                  unsigned int *variant, unsigned int *revision,
                                  unsigned int *capacity, unsigned int *cluster) {
  if (!strcasecmp(part, "0xd05")) {
    *variant = 2u; *revision = 0u; *capacity = 159u; *cluster = 0u;
  } else if (!strcasecmp(part, "0xd0b")) {
    *variant = 4u; *revision = 0u; *capacity = 561u; *cluster = 1u;
  } else if (!strcasecmp(part, "0xd41")) {
    *variant = 1u; *revision = 1u; *capacity = 632u; *cluster = 1u;
  } else if (!strcasecmp(part, "0xd44") || !strcasecmp(part, "0xd4e") || !strcasecmp(part, "0xd82")) {
    *variant = 1u; *revision = 0u; *capacity = 1024u; *cluster = 2u;
  } else if (!strcasecmp(part, "0xd46") || !strcasecmp(part, "0xd80")) {
    *variant = 1u; *revision = 1u; *capacity = 193u; *cluster = 0u;
  } else if (!strcasecmp(part, "0xd4d") || !strcasecmp(part, "0xd81")) {
    *variant = 1u; *revision = 0u; *capacity = 927u; *cluster = 1u;
  } else {
    *variant = 1u; *revision = 0u;
    *capacity = cpu < 4 ? 159u : (cpu < 6 ? 561u : 1024u);
    *cluster = cpu < 4 ? 0u : (cpu < 6 ? 1u : 2u);
  }
}

static void load_cpu_profile(struct cpu_profile_view *view) {
  static const char *fallback_parts[8] = {
    "0xd05", "0xd05", "0xd05", "0xd05", "0xd0b", "0xd0b", "0xd44", "0xd44"
  };
  static const char *fallback_models[8] = {
    "Cortex-A55", "Cortex-A55", "Cortex-A55", "Cortex-A55",
    "Cortex-A76", "Cortex-A76", "Cortex-X1", "Cortex-X1"
  };
  char leaf[96];
  char path[PATH_MAX];
  memset(view, 0, sizeof(*view));
  profile_line_value("cpu_implementer", "0x41", view->implementer, sizeof(view->implementer));
  profile_line_value("device_hardware", "raven", view->hardware, sizeof(view->hardware));
  profile_line_value("cpu_allowed_features", XENOID_DEFAULT_ARMV82_FEATURES,
                     view->allowed_features, sizeof(view->allowed_features));
  long cnt = read_long_default(PROFILE_DIR "/cpu_count", 8);
  view->count = (cnt == 9) ? 9u : 8u;
  for (unsigned int cpu = 0; cpu < view->count; cpu++) {
    const char *fb_part = cpu < 8u ? fallback_parts[cpu] : "0xd4e";
    const char *fb_model = cpu < 8u ? fallback_models[cpu] : "Cortex-X3";
    snprintf(leaf, sizeof(leaf), "cpu_%u_part", cpu);
    profile_line_value(leaf, fb_part, view->part[cpu], sizeof(view->part[cpu]));
    snprintf(leaf, sizeof(leaf), "cpu_%u_model", cpu);
    profile_line_value(leaf, fb_model, view->model[cpu], sizeof(view->model[cpu]));
    unsigned int dv = 0, dr = 0, dc = 0, dcl = 0;
    default_core_geometry(view->part[cpu], cpu, &dv, &dr, &dc, &dcl);
    snprintf(path, sizeof(path), PROFILE_DIR "/cpu_%d_variant", cpu);
    long v = read_long_default(path, (long)dv);
    snprintf(path, sizeof(path), PROFILE_DIR "/cpu_%d_revision", cpu);
    long r = read_long_default(path, (long)dr);
    snprintf(path, sizeof(path), PROFILE_DIR "/cpu_%d_capacity", cpu);
    long c = read_long_default(path, (long)dc);
    view->variant[cpu] = (v >= 0 && v <= 15) ? (unsigned int)v : dv;
    view->revision[cpu] = (r >= 0 && r <= 15) ? (unsigned int)r : dr;
    view->capacity[cpu] = (c >= 1 && c <= 1024) ? (unsigned int)c : dc;
    view->cluster[cpu] = dcl;
  }
}

static unsigned long long compute_midr_el1(const struct cpu_profile_view *view, size_t slot) {
  unsigned long impl = strtoul(view->implementer, NULL, 0) & 0xffUL;
  unsigned long part = strtoul(view->part[slot], NULL, 0) & 0xfffUL;
  unsigned long var = view->variant[slot] & 0xfUL;
  unsigned long rev = view->revision[slot] & 0xfUL;
  return ((unsigned long long)impl << 24)
       | ((unsigned long long)var << 20)
       | (0xfULL << 16)
       | ((unsigned long long)part << 4)
       | (unsigned long long)rev;
}

static unsigned int parse_online_mask(const char *online) {
  unsigned int mask = 0u;
  if (!online) return 0u;
  const char *p = online;
  while (*p >= '0' && *p <= '9') {
    char *end = NULL;
    unsigned long first = strtoul(p, &end, 10), last = first;
    if (*end == '-') {
      p = end + 1;
      if (*p < '0' || *p > '9') break;
      last = strtoul(p, &end, 10);
    }
    for (unsigned long cpu = first; cpu <= last && cpu < 8; cpu++) {
      mask |= (1u << cpu);
    }
    p = end;
    if (*p != ',') break;
    p++;
  }
  return mask;
}

static void format_cpu_list(unsigned int mask, char *out, size_t out_size) {
  size_t pos = 0;
  out[0] = '\0';
  for (unsigned int cpu = 0; cpu < 8; ) {
    if (!(mask & (1u << cpu))) { cpu++; continue; }
    unsigned int start = cpu;
    while (cpu + 1 < 8 && (mask & (1u << (cpu + 1)))) cpu++;
    int n;
    if (start == cpu) {
      n = snprintf(out + pos, out_size - pos, "%s%u", pos ? "," : "", start);
    } else {
      n = snprintf(out + pos, out_size - pos, "%s%u-%u", pos ? "," : "", start, cpu);
    }
    if (n <= 0 || pos + (size_t)n >= out_size) break;
    pos += (size_t)n;
    cpu++;
  }
  if (pos + 1 < out_size) { out[pos++] = '\n'; out[pos] = '\0'; }
}

static int restore_cpu_sysfs(const char *mountinfo) {
  const char *const targets[] = { "/sys/devices/system/cpu", NULL };
  int fail = cleanup_legacy_cpu_detail_mounts(mountinfo);
  fail += cleanup_target_list(mountinfo, targets);
  if (fail) return -1;
  return access(targets[0], R_OK);
}

static int token_in_list(const char *list, const char *token) {
  if (!list || !*list || !token || !*token) return 1;
  size_t tlen = strlen(token);
  const char *p = list;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!*p) break;
    const char *start = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    if ((size_t)(p - start) == tlen && memcmp(start, token, tlen) == 0) return 1;
  }
  return 0;
}

static char *read_cpu_features(const char *allowed_features) {
  FILE *source = fopen("/proc/cpuinfo", "re");
  if (!source) return NULL;
  char *line = NULL;
  size_t capacity = 0;
  while (getline(&line, &capacity, source) >= 0) {
    if (strncmp(line, "Features", 8)) continue;
    char *value = line + 8;
    value += strspn(value, " \t");
    if (*value != ':') continue;
    char *out = line;
    char *save;
    for (char *token = strtok_r(value + 1, " \t\r\n", &save); token;
         token = strtok_r(NULL, " \t\r\n", &save)) {
      if (!token_in_list(allowed_features, token)) continue;
      size_t length = strlen(token);
      if (out != line) *out++ = ' ';
      memmove(out, token, length);
      out += length;
    }
    *out = 0;
    fclose(source);
    return line;
  }
  fclose(source);
  free(line);
  return NULL;
}

static int write_cpuinfo(FILE *out, const char *online, const char *features,
                         const struct cpu_profile_view *view) {
  fputs("Processor\t: AArch64 Processor (aarch64)\n", out);
  const char *p = online;
  do {
    char *end;
    errno = 0;
    if (*p < '0' || *p > '9') goto invalid;
    unsigned long first = strtoul(p, &end, 10), last = first;
    if (*end == '-') {
      p = end + 1;
      if (*p < '0' || *p > '9') goto invalid;
      last = strtoul(p, &end, 10);
    }
    if (errno || first > last || last > UINT_MAX) goto invalid;
    for (unsigned long cpu = first; cpu <= last; cpu++) {
      /* The profile labels cores; the online set comes from the scheduler. */
      size_t slot = cpu % (view->count ? view->count : 8u);
      fprintf(out, "processor\t: %lu\nmodel name\t: %s\n", cpu, view->model[slot]);
      if (features && *features) fprintf(out, "Features\t: %s\n", features);
      fprintf(out,
              "CPU implementer\t: %s\n"
              "CPU architecture: 8\n"
              "CPU variant\t: 0x%x\n"
              "CPU part\t: %s\n"
              "CPU revision\t: %u\n\n",
              view->implementer, view->variant[slot], view->part[slot], view->revision[slot]);
      if (cpu == last) break;
    }
    p = end;
    if (*p != ',') break;
    p++;
  } while (1);
  if (*p && strcmp(p, "\n")) goto invalid;
  return fprintf(out, "Hardware\t: %s\n", view->hardware) < 0 || ferror(out) ? -1 : 0;
invalid:
  errno = EINVAL;
  return -1;
}

/* Single-file bind-mounts staged under OVERLAY_DIR (automatically hidden in
   app mountinfo by xenoid_kmod and exempted by BPF LSM tmpfs staging rule).
   Keeps /sys/devices/system/cpu/{online,possible,present} 100% live kernel-owned. */
static int overlay_cpu_sysfs_identity(const char *online, const struct cpu_profile_view *view) {
  unsigned int online_mask = parse_online_mask(online);
  int fail = 0;
  unsigned int limit = view->count <= XENOID_MAX_CPUS ? view->count : 8u;
  for (unsigned int cpu = 0; cpu < limit; cpu++) {
    if (!(online_mask & (1u << cpu))) continue;
    unsigned int cl = view->cluster[cpu];
    unsigned int cl_mask = 0u;
    for (unsigned int other = 0; other < limit; other++) {
      if ((online_mask & (1u << other)) && view->cluster[other] == cl)
        cl_mask |= (1u << other);
    }
    char name[64], target[PATH_MAX], content[64];

    snprintf(name, sizeof(name), "cpu%u_midr_el1", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/regs/identification/midr_el1", cpu);
    snprintf(content, sizeof(content), "0x%016llx\n", compute_midr_el1(view, cpu));
    fail += overlay_text_optional(name, target, content) != 0;

    snprintf(name, sizeof(name), "cpu%u_revidr_el1", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/regs/identification/revidr_el1", cpu);
    fail += overlay_text_optional(name, target, "0x0000000000000000\n") != 0;

    snprintf(name, sizeof(name), "cpu%u_capacity", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/cpu_capacity", cpu);
    snprintf(content, sizeof(content), "%u\n", view->capacity[cpu]);
    fail += overlay_text_optional(name, target, content) != 0;

    snprintf(name, sizeof(name), "cpu%u_cluster_id", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/topology/cluster_id", cpu);
    snprintf(content, sizeof(content), "%u\n", cl);
    fail += overlay_text_optional(name, target, content) != 0;

    snprintf(content, sizeof(content), "%02x\n", cl_mask);
    snprintf(name, sizeof(name), "cpu%u_cluster_cpus", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/topology/cluster_cpus", cpu);
    fail += overlay_text_optional(name, target, content) != 0;

    snprintf(name, sizeof(name), "cpu%u_core_siblings", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/topology/core_siblings", cpu);
    fail += overlay_text_optional(name, target, content) != 0;

    format_cpu_list(cl_mask, content, sizeof(content));
    snprintf(name, sizeof(name), "cpu%u_cluster_cpus_list", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/topology/cluster_cpus_list", cpu);
    fail += overlay_text_optional(name, target, content) != 0;

    snprintf(name, sizeof(name), "cpu%u_core_siblings_list", cpu);
    snprintf(target, sizeof(target), "/sys/devices/system/cpu/cpu%u/topology/core_siblings_list", cpu);
    fail += overlay_text_optional(name, target, content) != 0;
  }
  return fail ? -1 : 0;
}

static int overlay_cpuinfo(const char *mountinfo) {
  const char *target = "/proc/cpuinfo";
  const char *const targets[] = { target, NULL };
  if (cleanup_target_list(mountinfo, targets)) return -1;

  char *online = read_all("/sys/devices/system/cpu/online");
  if (!online) return -1;
  struct cpu_profile_view view;
  load_cpu_profile(&view);
  char *features = read_cpu_features(view.allowed_features); /* Host ∩ SoC ISA allowlist. */
  const char *stage = OVERLAY_DIR "/cpuinfo";
  FILE *out = fopen(stage, "we");
  int rc = -1;
  if (out) {
    rc = write_cpuinfo(out, online, features, &view);
    if (fclose(out)) rc = -1;
    if (rc == 0 && (chmod(stage, 0444) || bind_file(stage, target))) rc = -1;
  }
  if (rc == 0 && overlay_cpu_sysfs_identity(online, &view) != 0) rc = -1;
  free(features);
  free(online);
  return rc;
}
static int overlay_version(void) {
  char date_str[64];
  read_profile_token("kernel_version_date", "Wed Oct 5 04:00:00 UTC 2022", date_str, sizeof(date_str));
  char version[256];
  int written = snprintf(version, sizeof(version),
      "Linux version %s (android-build@abfarm) (Android (9352603) clang version 14.0.7) "
      "#1 SMP PREEMPT %s\n", xenoid_kernel_release(), date_str);
  if (written < 0 || (size_t)written >= sizeof(version)) return -1;
  return overlay_text("version", "/proc/version", version);
}
static int overlay_cmdline(void) {
  char *serial = first_or_default(PROFILE_DIR "/serial", "3A4940E5EDFA\n");
  serial[strcspn(serial, "\r\n")] = 0;
  char hw[64], sku[64], tty[32];
  read_profile_token("device_hardware", "raven", hw, sizeof(hw));
  read_profile_token("device_sku", "G8V0U", sku, sizeof(sku));
  read_profile_token("kernel_tty", "ttySAC0", tty, sizeof(tty));
  char cmdline[1024];
  snprintf(cmdline, sizeof(cmdline),
           "console=%s androidboot.hardware=%s androidboot.hardware.sku=%s "
           "androidboot.verifiedbootstate=green androidboot.veritymode=enforcing "
           "androidboot.serialno=%s\n", tty, hw, sku, serial);
  free(serial);
  return overlay_text("cmdline", "/proc/cmdline", cmdline);
}

static int overlay_framebuffer(void) {
  int fail = 0;
  long width = read_long_default(PROFILE_DIR "/display_width", 1440);
  long height = read_long_default(PROFILE_DIR "/display_height", 3120);
  long default_refresh = read_long_default(PROFILE_DIR "/display_defaultRefreshRateHz", 120);
  long peak_refresh = read_long_default(PROFILE_DIR "/display_peakRefreshRateHz", default_refresh);
  if (width < 320) width = 1440;
  if (height < 480) height = 3120;
  if (default_refresh != 60 && default_refresh != 90 && default_refresh != 120) default_refresh = 120;
  if (peak_refresh != 60 && peak_refresh != 90 && peak_refresh != 120) peak_refresh = default_refresh;
  char fb_name[64], fb_proc[96], fb_sys[96], buf[128];
  read_profile_token("display_fb_name", "exynos-drm", fb_name, sizeof(fb_name));
  snprintf(fb_proc, sizeof(fb_proc), "0 %s\n", fb_name);
  snprintf(fb_sys, sizeof(fb_sys), "%s\n", fb_name);
  fail += overlay_text_optional("proc_fb", "/proc/fb", fb_proc) != 0;
  fail += overlay_text_optional("fb0_name", "/sys/class/graphics/fb0/name", fb_sys) != 0;
  snprintf(buf, sizeof(buf), "%ld,%ld\n", width, height);
  fail += overlay_text_optional("fb0_virtual_size", "/sys/class/graphics/fb0/virtual_size", buf) != 0;
  fail += overlay_text_optional("fb0_bits_per_pixel", "/sys/class/graphics/fb0/bits_per_pixel", "32\n") != 0;
  if (peak_refresh == 90) {
    snprintf(buf, sizeof(buf), "U:%ldx%ldp-60\nU:%ldx%ldp-90\n", width, height, width, height);
  } else if (peak_refresh == 60) {
    snprintf(buf, sizeof(buf), "U:%ldx%ldp-60\n", width, height);
  } else {
    snprintf(buf, sizeof(buf), "U:%ldx%ldp-60\nU:%ldx%ldp-120\n", width, height, width, height);
  }
  fail += overlay_text_optional("fb0_modes", "/sys/class/graphics/fb0/modes", buf) != 0;
  long_line(buf, sizeof(buf), default_refresh);
  fail += overlay_text_optional("fb0_refresh_rate", "/sys/class/graphics/fb0/refresh_rate", buf) != 0;
  return fail ? -1 : 0;
}

static int overlay_backlight_leds(void) {
  int fail = 0;
  char *brightness = read_all("/sys/class/backlight/panel0-backlight/brightness");
  char *maximum = read_all("/sys/class/backlight/panel0-backlight/max_brightness");
  if (brightness && brightness[0]) {
    fail += overlay_text_optional(
        "panel0_brightness", "/sys/class/backlight/panel0-backlight/brightness", brightness) != 0;
    fail += overlay_text_optional(
        "panel0_actual_brightness", "/sys/class/backlight/panel0-backlight/actual_brightness", brightness) != 0;
    fail += overlay_text_optional(
        "lcd_backlight_brightness", "/sys/class/leds/lcd-backlight/brightness", brightness) != 0;
  }
  if (maximum && maximum[0]) {
    fail += overlay_text_optional(
        "panel0_max_brightness", "/sys/class/backlight/panel0-backlight/max_brightness", maximum) != 0;
    fail += overlay_text_optional(
        "lcd_backlight_max", "/sys/class/leds/lcd-backlight/max_brightness", maximum) != 0;
  }
  free(brightness);
  free(maximum);
  fail += overlay_text_optional("panel0_type", "/sys/class/backlight/panel0-backlight/type", "raw\n") != 0;
  fail += overlay_text_optional("vibrator_brightness", "/sys/class/leds/vibrator/brightness", "0\n") != 0;
  fail += overlay_text_optional("vibrator_max", "/sys/class/leds/vibrator/max_brightness", "1\n") != 0;
  fail += overlay_text_optional("flash_brightness", "/sys/class/leds/white:flash/brightness", "0\n") != 0;
  fail += overlay_text_optional("flash_max", "/sys/class/leds/white:flash/max_brightness", "255\n") != 0;
  return fail ? -1 : 0;
}

struct input_event_ref {
  char event[32];
  char sysname[32];
};

static int numeric_name(const char *name, const char *prefix) {
  size_t length = strlen(prefix);
  if (strncmp(name, prefix, length)) return 0;
  const char *digits = name + length;
  return *digits && digits[strspn(digits, "0123456789")] == 0;
}

static int load_container_input_events(struct input_event_ref events[2]) {
  FILE *state = fopen(OVERLAY_ROOT "/input_events", "re");
  if (!state) return -1;
  unsigned int count = 0;
  char line[80];
  while (fgets(line, sizeof(line), state)) {
    char extra;
    if (count == 2 || sscanf(line, "%31s %31s %c", events[count].event,
                             events[count].sysname, &extra) != 2 ||
        !numeric_name(events[count].event, "event") ||
        !numeric_name(events[count].sysname, "input") ||
        (count && !strcmp(events[0].event, events[count].event))) {
      fclose(state);
      errno = EINVAL;
      return -1;
    }
    count++;
  }
  int error = ferror(state) ? errno : 0;
  fclose(state);
  if (error || count == 0) {
    errno = error ? error : ENODEV;
    return -1;
  }
  return (int)count;
}

static int input_event_is_current(const struct input_event_ref *event) {
  char path[128];
  struct stat st;
  snprintf(path, sizeof(path), "/dev/input/%s", event->event);
  if (lstat(path, &st) || !S_ISCHR(st.st_mode)) return 0;
  snprintf(path, sizeof(path), "/sys/class/input/%s/%s/dev", event->sysname, event->event);
  FILE *sysfs = fopen(path, "re");
  if (!sysfs) return 0;
  unsigned int maj, min;
  char extra;
  int count = fscanf(sysfs, "%u:%u %c", &maj, &min, &extra);
  fclose(sysfs);
  return count == 2 && maj == major(st.st_rdev) && min == minor(st.st_rdev);
}

static int input_record_matches(const char *start, const char *end,
                                const struct input_event_ref *event) {
  int sysname_match = 0, handler_match = 0;
  size_t name_length = strlen(event->sysname), event_length = strlen(event->event);
  for (const char *line = start; line < end;) {
    const char *nl = memchr(line, '\n', (size_t)(end - line));
    if (!nl) nl = end;
    size_t length = (size_t)(nl - line);
    if (length > 9 + name_length && !memcmp(line, "S: Sysfs=", 9)) {
      const char *name = nl - name_length;
      sysname_match = name[-1] == '/' && !memcmp(name, event->sysname, name_length);
    } else if (length > 12 && !memcmp(line, "H: Handlers=", 12)) {
      for (const char *token = line + 12; token < nl;) {
        const char *sep = memchr(token, ' ', (size_t)(nl - token));
        if (!sep) sep = nl;
        if ((size_t)(sep - token) == event_length && !memcmp(token, event->event, event_length)) {
          handler_match = 1;
          break;
        }
        token = sep == nl ? nl : sep + 1;
      }
    }
    line = nl == end ? end : nl + 1;
  }
  return sysname_match && handler_match;
}

static int collect_input_proc_records(const char *kernel_input,
                                      const struct input_event_ref events[2], int count,
                                      char *body, size_t capacity) {
  size_t used = 0;
  for (int i = 0; i < count; i++) {
    const char *cursor = kernel_input;
    for (;;) {
      if (!*cursor) { errno = ENODEV; return -1; }
      const char *sep = strstr(cursor, "\n\n");
      const char *end = sep ? sep : cursor + strlen(cursor);
      if (input_record_matches(cursor, end, &events[i])) {
        size_t length = (size_t)(end - cursor);
        if (length + 3 > capacity - used) { errno = EOVERFLOW; return -1; }
        memcpy(body + used, cursor, length);
        used += length;
        body[used++] = '\n';
        body[used++] = '\n';
        break;
      }
      cursor = sep ? sep + 2 : end;
    }
  }
  body[used] = 0;
  return 0;
}

static int overlay_input_devices(int mount_targets) {
  const char *target = "/proc/bus/input/devices";
  const char *real_stage = OVERLAY_DIR "/real_proc_input_devices";
  if (mount_targets && bind_preserve_live(target, real_stage)) return -1;

  struct input_event_ref events[2];
  int count = load_container_input_events(events);
  for (int attempt = 0; mount_targets && count < 0 && errno == ENOENT && attempt < 30; attempt++) {
    struct timespec delay = {.tv_sec = 0, .tv_nsec = 50000000L};
    nanosleep(&delay, NULL);
    count = load_container_input_events(events);
  }

  char body[8192];
  int error = count < 0 ? errno : 0;
  if (!error) {
    char *kernel_input = read_all(real_stage);
    if (!kernel_input) error = ENOMEM;
    else if (collect_input_proc_records(kernel_input, events, count, body, sizeof(body)))
      error = errno;
    free(kernel_input);
    for (int i = 0; !error && i < count; i++) {
      if (!input_event_is_current(&events[i])) error = ENODEV;
    }
  }
  /* Never fall back to a host device or invent an evdev index. Clear any
     previously installed view when the service cannot prove device ownership. */
  if (refresh_overlay_text("proc_bus_input_devices", target, error ? "" : body, mount_targets))
    return -1;
  if (error) { errno = error; return -1; }
  return 0;
}

static int overlay_boot_id(const char *boot) {
  return overlay_text("boot_id", "/proc/sys/kernel/random/boot_id", boot);
}
static int overlay_random_sysctls(void) {
  int fail = 0;
  fail += overlay_text_optional("random_entropy_avail", "/proc/sys/kernel/random/entropy_avail", "4096\n") != 0;
  fail += overlay_text_optional("random_poolsize", "/proc/sys/kernel/random/poolsize", "4096\n") != 0;
  fail += overlay_text_optional("random_urandom_min_reseed_secs", "/proc/sys/kernel/random/urandom_min_reseed_secs", "60\n") != 0;
  return fail ? -1 : 0;
}


static void status_one(const char *target) {
  char cmd[512]; snprintf(cmd, sizeof(cmd), "grep ' %s ' /proc/self/mountinfo >/dev/null 2>&1", target);
  printf("%s=%s\n", target, system(cmd) == 0 ? "overlay" : "real");
}
static int refresh_telemetry(int mount_targets) {
  struct timespec now;
  struct xenoid_battery_sample battery;
  if (clock_gettime(CLOCK_BOOTTIME, &now)) return -1;
  char *boot = first_or_default(XENOID_PROFILE_DIR "/boot_id", XENOID_DEFAULT_BOOT_ID "\n");
  if (!boot) return -1;
  unsigned int seed = xenoid_boot_seed(boot);
  free(boot);
  if (publish_battery((unsigned long long)now.tv_sec, seed, mount_targets, &battery)) return -1;
  if (overlay_thermal_zones(mount_targets, (unsigned long long)now.tv_sec,
                            seed, battery.temperature_deci_c)) return -1;
  return overlay_memory_proc_details(mount_targets);
}

static int seed_kernel_telemetry(void) {
  char *boot = first_or_default(XENOID_PROFILE_DIR "/boot_id", XENOID_DEFAULT_BOOT_ID "\n");
  if (!boot) return -1;
  long total = read_long_default(XENOID_PROFILE_DIR "/memory_totalBytes", XENOID_MEMORY_TOTAL_BYTES);
  long kib = read_long_default(XENOID_PROFILE_DIR "/memory_totalKiB", XENOID_MEMORY_TOTAL_BYTES / 1024);
  long swap = read_long_default(XENOID_PROFILE_DIR "/memory_swapBytes", 0);
  if (!xenoid_memory_profile_valid(total, swap) || kib != total / 1024) {
    free(boot);
    errno = EINVAL;
    return -1;
  }
  char line[128];
  snprintf(line, sizeof(line), "%u %ld %ld\n", xenoid_boot_seed(boot), total, swap);
  int rc = publish_telemetry_value(XENOID_TELEMETRY_PROFILE_PARAM, line, 1) || overlay_boot_id(boot);
  free(boot);
  return rc ? -1 : 0;
}

static int apply(void) {
  ensure_dir("/data/local/tmp");
  ensure_dir("/mnt");
  ensure_dir("/mnt/vendor");
  ensure_dir(OVERLAY_ROOT);
  chmod(OVERLAY_ROOT, 0700);
  if (ensure_dir(OVERLAY_DIR)) return 2;
  /* Stale-marker repair: markers live on the persistent /data volume while
     bind mounts die with each container recreation or sysfs node replace.
     Sweep every .mounted_* marker; bind_file remounts from mountinfo truth. */
  {
    DIR *d = opendir(OVERLAY_DIR);
    if (d) {
      struct dirent *de;
      while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, ".mounted_", 9) != 0) continue;
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", OVERLAY_DIR, de->d_name);
        unlink(path);
      }
      closedir(d);
    }
  }
  int fail = 0;
  char *mi = read_mountinfo();
  if (!mi) { fprintf(stderr, "mountinfo read failed: %s\n", strerror(errno)); return 2; }
  if (restore_cpu_sysfs(mi)) { printf("cpu_sysfs=fail:%s\n", strerror(errno)); fail++; }
  else {
    printf("cpu_sysfs=ok\n");
    if (overlay_cpuinfo(mi)) { printf("cpuinfo=fail:%s\n", strerror(errno)); fail++; }
    else printf("cpuinfo=ok\n");
  }
  fail += cleanup_target_list(mi, deprecated_dynamic_targets);
  free(mi);
  if (seed_kernel_telemetry()) { printf("kernel_telemetry=fail:%s\n", strerror(errno)); fail++; } else printf("kernel_telemetry=ok\n");
  if (mkdir(XENOID_PROFILE_DIR, 0755) == 0) {
    chmod(XENOID_PROFILE_DIR, 0755);
  } else if (errno != EEXIST) {
    return 2;
  }
  int hz = xenoid_refresh_hz();
  if (write_text(PROFILE_DIR "/display_refresh_hz", hz == 60 ? "60\n" : (hz == 90 ? "90\n" : "120\n"))) {
    printf("display_refresh_hz=fail\n");
    fail++;
  }
  {
    char *cam_tsv = read_all(PROFILE_DIR "/camera_profiles.tsv");
    if (cam_tsv) {
      if (ensure_dir("/data/misc") == 0 && ensure_dir("/data/misc/camera") == 0) {
        (void)chmod("/data/misc/camera", 0700);
        (void)write_text("/data/misc/camera/profiles.tsv", cam_tsv);
        (void)chmod("/data/misc/camera/profiles.tsv", 0644);
      }
      free(cam_tsv);
    }
  }
  int impulse = xenoid_touch_open(XENOID_PROFILE_DIR, O_RDWR | O_CREAT);
  if (impulse < 0) { printf("touch_impulse=fail\n"); fail++; }
  else close(impulse);
  if (overlay_random_sysctls()) { printf("random_sysctls=fail:%s\n", strerror(errno)); fail++; } else printf("random_sysctls=ok\n");
  if (overlay_version()) { printf("version=fail:%s\n", strerror(errno)); fail++; } else printf("version=ok\n");
  if (overlay_cmdline()) { printf("cmdline=fail:%s\n", strerror(errno)); fail++; } else printf("cmdline=ok\n");
  if (overlay_kernel_proc_misc()) { printf("kernel_proc_misc=fail:%s\n", strerror(errno)); fail++; } else printf("kernel_proc_misc=ok\n");
  if (overlay_kernel_hardening_sysctls()) { printf("kernel_hardening_sysctls=fail:%s\n", strerror(errno)); fail++; } else printf("kernel_hardening_sysctls=ok\n");
  if (overlay_proc_identity_tables()) { printf("proc_identity_tables=fail:%s\n", strerror(errno)); fail++; } else printf("proc_identity_tables=ok\n");
  if (overlay_storage_proc()) { printf("storage_proc=fail:%s\n", strerror(errno)); fail++; } else printf("storage_proc=ok\n");
  if (overlay_block_sysfs()) { printf("block_sysfs=fail:%s\n", strerror(errno)); fail++; } else printf("block_sysfs=ok\n");
  if (overlay_kallsyms_tracing()) { printf("kallsyms_tracing=fail:%s\n", strerror(errno)); fail++; } else printf("kallsyms_tracing=ok\n");
  if (overlay_kernel_virtualization_texts()) { printf("virtualization_texts=fail:%s\n", strerror(errno)); fail++; } else printf("virtualization_texts=ok\n");
  if (overlay_kernel_device_tables()) { printf("kernel_device_tables=fail:%s\n", strerror(errno)); fail++; } else printf("kernel_device_tables=ok\n");
  if (overlay_devicetree_identity()) { printf("devicetree=fail:%s\n", strerror(errno)); fail++; } else printf("devicetree=ok\n");
  if (overlay_dmi_hypervisor()) { printf("dmi_hypervisor=fail:%s\n", strerror(errno)); fail++; } else printf("dmi_hypervisor=ok\n");
  if (overlay_build_props()) { printf("build_props=fail:%s\n", strerror(errno)); fail++; } else printf("build_props=ok\n");
  if (overlay_extra_build_props()) { printf("extra_build_props=fail:%s\n", strerror(errno)); fail++; } else printf("extra_build_props=ok\n");
  if (refresh_telemetry(1)) { printf("telemetry=fail:%s\n", strerror(errno)); fail++; } else printf("telemetry=ok\n");
  if (overlay_framebuffer()) { printf("framebuffer=fail:%s\n", strerror(errno)); fail++; } else printf("framebuffer=ok\n");
  if (overlay_backlight_leds()) { printf("backlight_leds=fail:%s\n", strerror(errno)); fail++; } else printf("backlight_leds=ok\n");
  if (overlay_usb_identity()) { printf("usb_identity=fail:%s\n", strerror(errno)); fail++; } else printf("usb_identity=ok\n");
  if (overlay_input_devices(1)) { printf("input_devices=fail:%s\n", strerror(errno)); fail++; } else printf("input_devices=ok\n");
  if (overlay_network_identity_files()) { printf("network_identity=fail:%s\n", strerror(errno)); fail++; } else printf("network_identity=ok\n");
  return fail ? 1 : 0;
}
static int revert(void) {
  int fail = 0;
  char *mi = read_mountinfo();
  if (!mi) { fprintf(stderr, "mountinfo read failed: %s\n", strerror(errno)); return 1; }
  fail += cleanup_legacy_cpu_detail_mounts(mi);
  fail += cleanup_target_list(mi, overlay_targets);
  fail += cleanup_target_list(mi, deprecated_dynamic_targets);
  fail += cleanup_target_list(mi, preserved_live_targets);
  free(mi);
  return fail ? 1 : 0;
}
static int isolate_sysfs_mounts(void) {
  /* Android keeps /sys in a shared peer group. Without isolating the parent,
     per-instance identity bind mounts propagate into sibling containers. */
  if (mount(NULL, "/sys", NULL, MS_REC | MS_PRIVATE, NULL) == 0) return 0;
  fprintf(stderr, "make-private /sys: %s\n", strerror(errno));
  return -1;
}
int main(int argc, char **argv) {
  const char *cmd = argc > 1 ? argv[1] : "status";
  int refresh = !strcmp(cmd, "refresh-telemetry") ||
      (!strcmp(cmd, "apply") && argc == 3 && !strcmp(argv[2], "--refresh-telemetry"));
  int refresh_input = !strcmp(cmd, "refresh-input");
  if (refresh || refresh_input || !strcmp(cmd, "apply") || !strcmp(cmd, "revert") || !strcmp(cmd, "cleanup")) {
    if (!refresh && !refresh_input) {
      ensure_dir("/mnt");
      ensure_dir("/mnt/vendor");
      if (ensure_dir(OVERLAY_ROOT)) return 2;
      chmod(OVERLAY_ROOT, 0700);
    }
    int lock = open(OVERLAY_LOCK, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock < 0) return 2;
    if (flock(lock, LOCK_EX | (refresh ? LOCK_NB : 0)) != 0) {
      /* The next scheduled tick will sample again; don't queue stale work. */
      close(lock);
      return 1;
    }
    int rc;
    if (refresh) rc = refresh_telemetry(0) ? 1 : 0;
    else if (refresh_input) rc = overlay_input_devices(0) ? 1 : 0;
    else if (isolate_sysfs_mounts()) rc = 2;
    else if (!strcmp(cmd, "apply")) rc = apply();
    else if (!strcmp(cmd, "revert")) rc = revert();
    else rc = cleanup();
    close(lock);
    return rc;
  }
  if (!strcmp(cmd, "status-json")) return status_json();
  printf("xenoid-overlay status\n");
  status_one("/proc/sys/kernel/random/boot_id"); status_one("/proc/sys/kernel/random/entropy_avail"); status_one("/sys/class/dmi/id/product_name"); status_one("/proc/device-tree/model"); status_one("/sys/firmware/devicetree/base/model"); status_one("/sys/fs/selinux/enforce"); status_one("/sys/fs/selinux/policyvers"); status_one("/sys/hypervisor/type"); status_one("/proc/cpuinfo"); status_one("/proc/bus/input/devices"); status_one("/proc/fb"); status_one("/sys/class/graphics/fb0/name"); status_one("/sys/class/power_supply/battery/capacity"); status_one("/sys/class/thermal/thermal_zone0/temp"); status_one("/sys/class/backlight/panel0-backlight/max_brightness");
  return 0;
}
